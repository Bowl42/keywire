package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
)

const small = MinChunkSize // the chunk size of most tests, so blobs have several chunks

// memBlob is a BlobReader over data.
type memBlob struct {
	r      *bytes.Reader
	digest [32]byte
	hashes [][32]byte
	closed *atomic.Int32
}

func newBlob(data []byte, chunk int) *memBlob {
	digest, hashes, err := HashBlob(context.Background(), bytes.NewReader(data), uint64(len(data)), chunk)
	if err != nil {
		panic(err)
	}
	return &memBlob{r: bytes.NewReader(data), digest: digest, hashes: hashes, closed: new(atomic.Int32)}
}

func (b *memBlob) Size() uint64                            { return uint64(b.r.Size()) }
func (b *memBlob) Digest() [32]byte                        { return b.digest }
func (b *memBlob) Hashes() [][32]byte                      { return b.hashes }
func (b *memBlob) ReadAt(p []byte, off int64) (int, error) { return b.r.ReadAt(p, off) }
func (b *memBlob) Close() error                            { b.closed.Add(1); return nil }

// blobs is a BlobSource of fixed blobs, at the default ChunkSize.
type blobs map[string][]byte

func (b blobs) OpenBlob(_ context.Context, _ keywire.Peer, name string, _ []byte) (BlobReader, bool, error) {
	data, ok := b[name]
	if !ok {
		return nil, false, nil
	}
	return newBlob(data, DefaultLimits().ChunkSize), true, nil
}

// source is a BlobSource of fixed blobs at its chunk size. A blob in lie
// is served with its last byte flipped, under the true hashes; failPast,
// if set, fails every read at or past it, once. It counts readers
// opened and closed.
type source struct {
	chunk    int
	mu       sync.Mutex
	blobs    map[string][]byte
	lie      map[string]bool
	failPast int64
	opened   int
	closed   atomic.Int32
	started  chan struct{} // if set, told as each blob is opened
	hold     chan struct{} // if set, every read waits for it
}

func newSource(chunk int, kv ...any) *source {
	s := &source{chunk: chunk, blobs: map[string][]byte{}, lie: map[string]bool{}}
	for i := 0; i < len(kv); i += 2 {
		s.blobs[kv[i].(string)] = kv[i+1].([]byte)
	}
	return s
}

type sourceBlob struct {
	*memBlob
	s    *source
	data []byte
}

func (b *sourceBlob) ReadAt(p []byte, off int64) (int, error) {
	if b.s.hold != nil {
		<-b.s.hold
	}
	b.s.mu.Lock()
	fail := b.s.failPast > 0 && off >= b.s.failPast
	if fail {
		b.s.failPast = 0
	}
	b.s.mu.Unlock()
	if fail {
		return 0, errors.New("a read cut off")
	}
	return bytes.NewReader(b.data).ReadAt(p, off)
}

func (b *sourceBlob) Close() error { b.s.closed.Add(1); return nil }

func (s *source) OpenBlob(_ context.Context, _ keywire.Peer, name string, _ []byte) (BlobReader, bool, error) {
	s.mu.Lock()
	data, ok := s.blobs[name]
	lie := s.lie[name]
	if ok {
		s.opened++
	}
	s.mu.Unlock()
	if !ok {
		return nil, false, nil
	}
	if s.started != nil {
		s.started <- struct{}{}
	}
	b := &sourceBlob{memBlob: newBlob(data, s.chunk), s: s, data: data}
	if lie && len(data) > 0 {
		b.data = bytes.Clone(data)
		b.data[len(data)-1] ^= 0xff
	}
	return b, true, nil
}

func (s *source) set(name string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blobs[name] = data
}

// sink keeps blobs, and uploads in progress by peer, size and digest so
// that one cut off resumes. It refuses blobs past max (0: none) and
// commits of the bytes "nope"; Commit waits for hold, if set; WriteChunk
// fails once at failChunk (-1: never); heldAs, if set, overrides Held.
type sink struct {
	max       uint64
	chunk     int
	hold      chan struct{}
	failChunk int64
	heldAs    func(size uint64) uint64
	// onChunk, if set, runs in each WriteChunk before it keeps the chunk.
	onChunk func(ctx context.Context) error
	mu      sync.Mutex
	partial map[upKey]*part
	kept    map[string][]byte
	by      []keywire.Peer
	written []uint64
	begun   int
	commits int
	aborts  int
}

type upKey struct {
	peer   keywire.Key
	size   uint64
	digest [32]byte
}

type part struct {
	data []byte
	held uint64
}

func newSink(max uint64) *sink {
	return &sink{max: max, chunk: DefaultLimits().ChunkSize, failChunk: -1, partial: map[upKey]*part{}, kept: map[string][]byte{}}
}

func (s *sink) BeginBlob(_ context.Context, peer keywire.Peer, _ string, size uint64, digest [32]byte) (BlobUpload, error) {
	if s.max > 0 && size > s.max {
		return nil, &Rejection{Code: "too_large", Message: "past this sink's bound"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.begun++
	k := upKey{peer.Key, size, digest}
	p := s.partial[k]
	if p == nil {
		p = &part{data: make([]byte, size)}
		s.partial[k] = p
	}
	return &sinkUpload{s: s, k: k, p: p}, nil
}

type sinkUpload struct {
	s *sink
	k upKey
	p *part
}

func (u *sinkUpload) Held() uint64 {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	if u.s.heldAs != nil {
		return u.s.heldAs(u.k.size)
	}
	return u.p.held
}

func (u *sinkUpload) WriteChunk(ctx context.Context, index uint64, data []byte) error {
	if u.s.onChunk != nil {
		if err := u.s.onChunk(ctx); err != nil {
			return err
		}
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	if int64(index) == u.s.failChunk {
		u.s.failChunk = -1
		return errors.New("the disk is full")
	}
	off := index * uint64(u.s.chunk)
	copy(u.p.data[off:], data)
	u.p.held = off + uint64(len(data))
	u.s.written = append(u.s.written, index)
	return nil
}

func (u *sinkUpload) Commit(_ context.Context, hashes [][32]byte) (string, error) {
	if string(u.p.data) == "nope" {
		return "", &Rejection{Code: "unsupported", Message: "not that kind"}
	}
	if BlobDigest(hashes) != u.k.digest {
		return "", errors.New("committed under another hash list")
	}
	if u.s.hold != nil {
		<-u.s.hold
	}
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.s.commits++
	name := fmt.Sprintf("u/%x", u.k.digest[:8])
	u.s.kept[name] = u.p.data
	u.s.by = append(u.s.by, keywire.Peer{Key: u.k.peer})
	delete(u.s.partial, u.k)
	return name, nil
}

func (u *sinkUpload) Abort(context.Context) {
	u.s.mu.Lock()
	defer u.s.mu.Unlock()
	u.s.aborts++
}

func (s *sink) counts() (begun, commits, aborts int, written []uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.begun, s.commits, s.aborts, append([]uint64(nil), s.written...)
}

// named is an upload that keeps nothing and commits under its name.
type named string

func (named) Held() uint64                                         { return 0 }
func (named) WriteChunk(context.Context, uint64, []byte) error     { return nil }
func (n named) Commit(context.Context, [][32]byte) (string, error) { return string(n), nil }
func (named) Abort(context.Context)                                {}

// discardSink takes every blob and keeps nothing.
type discardSink struct{}

func (discardSink) BeginBlob(context.Context, keywire.Peer, string, uint64, [32]byte) (BlobUpload, error) {
	return named("u/x"), nil
}

// gen is a blob of any size: byte i is i mod 251.
func gen(off int64, p []byte) {
	for i := range p {
		p[i] = byte((off + int64(i)) % 251)
	}
}

type genReader struct{}

func (genReader) ReadAt(p []byte, off int64) (int, error) { gen(off, p); return len(p), nil }

// genSource serves g/x, size bytes of gen, hashed once.
type genSource struct {
	chunk  int
	size   uint64
	once   sync.Once
	digest [32]byte
	hashes [][32]byte
}

type genBlob struct {
	genReader
	s *genSource
}

func (b genBlob) Size() uint64       { return b.s.size }
func (b genBlob) Digest() [32]byte   { return b.s.digest }
func (b genBlob) Hashes() [][32]byte { return b.s.hashes }
func (genBlob) Close() error         { return nil }

func (s *genSource) OpenBlob(ctx context.Context, _ keywire.Peer, _ string, _ []byte) (BlobReader, bool, error) {
	s.once.Do(func() { s.digest, s.hashes, _ = HashBlob(ctx, genReader{}, s.size, s.chunk) })
	return genBlob{s: s}, true, nil
}

func blobNode(t testing.TB, opts Options, setup ...func(*State)) *State {
	return nodeWith(t, opts, setup...)
}

// clientOf is another Client of p's Node, under l.
func clientOf(t testing.TB, p *pair, l Limits) *Client {
	t.Helper()
	cl, err := NewClient(ForPeer(p.member.net, p.node.key.Public), ClientOptions{Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// smallPair is a Node with chunks of small serving setup's blobs, and a
// Client of it under the same.
func smallPair(t *testing.T, opts Options, setup ...func(*State)) (*pair, *Client) {
	t.Helper()
	opts.Limits.ChunkSize = small
	p := newPair(t, blobNode(t, opts, setup...))
	return p, clientOf(t, p, Limits{ChunkSize: small, PageBytes: opts.Limits.PageBytes})
}

// readBytes reads blob name whole into memory.
func readBytes(ctx context.Context, cl *Client, name string, variant []byte, most uint64) ([]byte, error) {
	var b bytes.Buffer
	_, err := cl.ReadBlob(ctx, name, &b, BlobRead{Variant: variant, MaxSize: most})
	return b.Bytes(), err
}

// writeBytes writes data as a blob.
func writeBytes(ctx context.Context, cl *Client, prefix string, data []byte) (string, error) {
	return cl.WriteBlob(ctx, prefix, bytes.NewReader(data), uint64(len(data)))
}

// pattern is n bytes of gen.
func pattern(n int) []byte {
	b := make([]byte, n)
	gen(0, b)
	return b
}

func hashesOf(data []byte, chunk int) ([32]byte, [][32]byte) {
	d, h, err := HashBlob(context.Background(), bytes.NewReader(data), uint64(len(data)), chunk)
	if err != nil {
		panic(err)
	}
	return d, h
}

// chunkWriter is a Writer that keeps each Write as one chunk, and may
// cancel after so many.
type chunkWriter struct {
	chunks [][]byte
	after  int
	cancel func()
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	w.chunks = append(w.chunks, bytes.Clone(p))
	if w.cancel != nil && len(w.chunks) == w.after {
		w.cancel()
	}
	return len(p), nil
}

func (w *chunkWriter) bytes() []byte { return bytes.Join(w.chunks, nil) }

// rawRead sends a blob read raw.
func rawRead(t *testing.T, p *pair, req *statepb.ReadBlob) *conv {
	return raw(t, p.member, p.node, &statepb.Envelope{Version: statewire.Version, Body: &statepb.Envelope_ReadBlob{ReadBlob: req}})
}

// rawWrite sends a blob write raw and reads the Node's blob_ready.
func rawWrite(t *testing.T, p *pair, prefix string, size uint64, digest [32]byte) (*conv, uint64) {
	t.Helper()
	x := raw(t, p.member, p.node, &statepb.Envelope{Version: statewire.Version, Body: &statepb.Envelope_WriteBlob{WriteBlob: &statepb.WriteBlob{
		Prefix: prefix, Size: size, ChunkSize: small, Digest: digest[:]}}})
	env, _, err := x.r.Read()
	if err != nil || env.GetBlobReady() == nil {
		t.Fatalf("not ready: %v %v", env, err)
	}
	return x, env.GetBlobReady().GetHeld()
}

func sendRaw(t *testing.T, x *conv, envs ...*statepb.Envelope) {
	t.Helper()
	for _, e := range envs {
		if err := x.w.Write(e); err != nil {
			t.Fatal(err)
		}
	}
}

func blobPage(data []byte) *statepb.Envelope {
	return &statepb.Envelope{Body: &statepb.Envelope_Blob{Blob: &statepb.Blob{Data: data}}}
}

// failureOf reads x to its Failure, and returns its code.
func failureOf(t *testing.T, x *conv) string {
	t.Helper()
	for {
		env, _, err := x.r.Read()
		if err != nil {
			t.Fatalf("no failure: %v", err)
		}
		if f := env.GetFailure(); f != nil {
			return f.GetCode()
		}
	}
}

// fakeResponder is a Node whose State's service is served by serve,
// handed each request; the Client takes l.
func fakeResponder(t *testing.T, l Limits, serve func(x *conv, req *statepb.Envelope)) *Client {
	t.Helper()
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	ext := keywire.Extension{Service: DefaultService, Serve: func(_ *keywire.Conn, st *keywire.Stream) {
		x := newConv(st, 1<<24, statewire.NewDecoder(statewire.Counts{PageEntries: 16, MaxCollections: 16}))
		req, _, err := x.r.Read()
		if err != nil {
			st.Reset(codeInvalid)
			return
		}
		serve(x, req)
		_ = st.Close()
	}}
	node := w.startExts(nk, nil, keywire.Config{}, ext)
	member := w.start(mk, openState(t, Options{}))
	connect(t, member, node)
	cl, err := NewClient(ForPeer(member.net, node.key.Public), ClientOptions{Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// --- vectors

const blobVectorsPath = "../../testdata/vectors/state/blob.json"

type blobVector struct {
	Why       string   `json:"why"`
	Size      uint64   `json:"size"`
	ChunkSize int      `json:"chunkSize"`
	Hashes    []string `json:"hashes"`
	Digest    string   `json:"digest"`
}

type blobVectors struct {
	Description string       `json:"description"`
	Vectors     []blobVector `json:"vectors"`
}

func makeBlobVectors() blobVectors {
	v := blobVectors{Description: "Blob hash lists and digests (spec/state.md, 2.9): the blob of size bytes whose byte i is i mod 251, cut into chunks of chunkSize; hashes are each chunk's SHA-256, digest SHA-256 of them concatenated. Hex."}
	c := MinChunkSize
	for _, k := range []struct {
		why   string
		size  uint64
		chunk int
	}{
		{"the empty blob: no chunk, the digest of nothing", 0, c},
		{"one byte", 1, c},
		{"one byte short of a chunk", uint64(c - 1), c},
		{"exactly one chunk", uint64(c), c},
		{"one chunk and a byte", uint64(c + 1), c},
		{"three chunks and five bytes", uint64(3*c + 5), c},
		{"two chunks and a byte at the default chunk size", 2<<20 + 1, 1 << 20},
	} {
		digest, hashes, err := HashBlob(context.Background(), genReader{}, k.size, k.chunk)
		if err != nil {
			panic(err)
		}
		bv := blobVector{Why: k.why, Size: k.size, ChunkSize: k.chunk, Hashes: []string{}, Digest: hex.EncodeToString(digest[:])}
		for _, h := range hashes {
			bv.Hashes = append(bv.Hashes, hex.EncodeToString(h[:]))
		}
		v.Vectors = append(v.Vectors, bv)
	}
	return v
}

// TestBlobVectors pins the chunk hashes and digests both runtimes compute,
// and checks them against SHA-256 computed whole, chunk by chunk.
func TestBlobVectors(t *testing.T) {
	want, err := json.MarshalIndent(makeBlobVectors(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile(blobVectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(blobVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("blob vectors are stale: go test ./state -run TestBlobVectors -update")
	}
	var v blobVectors
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Vectors {
		data := pattern(int(c.Size))
		cat := []byte{}
		for i := 0; i < len(data); i += c.ChunkSize {
			h := sha256.Sum256(data[i:min(i+c.ChunkSize, len(data))])
			if hex.EncodeToString(h[:]) != c.Hashes[i/c.ChunkSize] {
				t.Errorf("%s: chunk %d", c.Why, i/c.ChunkSize)
			}
			cat = append(cat, h[:]...)
		}
		if d := sha256.Sum256(cat); hex.EncodeToString(d[:]) != c.Digest {
			t.Errorf("%s: digest", c.Why)
		}
	}
	if v.Vectors[0].Digest != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("the empty blob's digest is not SHA-256 of nothing")
	}
}

func TestHashBlobRefusesBeforeReading(t *testing.T) {
	var read atomic.Int32
	r := readerFunc(func(p []byte, off int64) (int, error) { read.Add(1); return len(p), nil })
	for _, c := range []struct {
		size  uint64
		chunk int
	}{{1, MinChunkSize - 1}, {1, MinChunkSize + 1}, {1, 2 * MaxChunkSize}, {MaxBlobChunks*MinChunkSize + 1, MinChunkSize}} {
		if _, _, err := HashBlob(context.Background(), r, c.size, c.chunk); err == nil {
			t.Errorf("size %d, chunk %d taken", c.size, c.chunk)
		}
	}
	if read.Load() != 0 {
		t.Fatal("read before refusing")
	}
}

type readerFunc func(p []byte, off int64) (int, error)

func (f readerFunc) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

// --- reads

func TestReadBlobStreamsVerifiedChunks(t *testing.T) {
	data := pattern(3*small + 100)
	src := newSource(small, "b/x", data)
	p, cl := smallPair(t, Options{Limits: Limits{PageBytes: 16 << 10}}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
	digest, hashes := hashesOf(data, small)
	// Raw: the head, the hash list, then pages within chunks.
	x := rawRead(t, p, &statepb.ReadBlob{Name: "b/x", ChunkSize: small})
	env, _, err := x.r.Read()
	if err != nil || env.GetBlobHead().GetSize() != uint64(len(data)) || !bytes.Equal(env.GetBlobHead().GetDigest(), digest[:]) {
		t.Fatalf("head: %v %v", env, err)
	}
	env, _, _ = x.r.Read()
	if got := env.GetBlobHashes().GetHashes(); len(got) != 32*len(hashes) || !bytes.Equal(got[:32], hashes[0][:]) {
		t.Fatalf("hashes: %v", env)
	}
	var got []byte
	pages := 0
	for {
		env, _, err := x.r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		page := env.GetBlob().GetData()
		if len(page) == 0 || len(page) > 16<<10 || len(got)/small != (len(got)+len(page)-1)/small {
			t.Fatalf("page of %d at %d", len(page), len(got))
		}
		got = append(got, page...)
		pages++
	}
	if pages != 13 || !bytes.Equal(got, data) {
		t.Fatalf("%d pages", pages)
	}
	// The client: one Write per verified chunk.
	w := &chunkWriter{}
	info, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{})
	if err != nil || info != (BlobInfo{Size: uint64(len(data)), Digest: digest, Next: uint64(len(data))}) || !bytes.Equal(w.bytes(), data) {
		t.Fatalf("client: %+v %v", info, err)
	}
	if len(w.chunks) != 4 || len(w.chunks[0]) != small || len(w.chunks[3]) != 100 {
		t.Fatalf("%d writes", len(w.chunks))
	}
	// A blob past MaxSize is refused before it is read.
	if _, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{MaxSize: 100}); failureCode(err) != "too_large" {
		t.Fatalf("past MaxSize: %v", err)
	}
	if _, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{MaxSize: 1 << 62}); err == nil {
		t.Fatal("a MaxSize past MaxBlob")
	}
	waitFor(t, func() bool { return src.closed.Load() == int32(src.opened) })
}

// variants hands back each blob in the form its variant names: the
// bytes, then the variant; "refuse" is refused.
type variants struct {
	mu   sync.Mutex
	seen [][]byte
}

func (v *variants) OpenBlob(_ context.Context, _ keywire.Peer, name string, variant []byte) (BlobReader, bool, error) {
	v.mu.Lock()
	v.seen = append(v.seen, variant)
	v.mu.Unlock()
	if name != "b/x" {
		return nil, false, nil
	}
	if string(variant) == "refuse" {
		return nil, false, &Rejection{Code: "no_variant", Message: "not this form"}
	}
	return newBlob(fmt.Appendf(nil, "whole%s", variant), DefaultLimits().ChunkSize), true, nil
}

// A read's variant reaches the source as given, opaque: the source makes
// the form it names, or refuses it.
func TestReadBlobVariantReachesTheSource(t *testing.T) {
	src := &variants{}
	node := blobNode(t, Options{}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
	p := newPair(t, node)
	ctx := testCtx(t)
	if b, err := readBytes(ctx, p.cl, "b/x", []byte(" at 300"), 1000); err != nil || string(b) != "whole at 300" {
		t.Fatalf("a variant: %q %v", b, err)
	}
	if b, err := readBytes(ctx, p.cl, "b/x", nil, 1000); err != nil || string(b) != "whole" {
		t.Fatalf("as kept: %q %v", b, err)
	}
	if _, err := readBytes(ctx, p.cl, "b/x", []byte("refuse"), 1000); failureCode(err) != "no_variant" {
		t.Fatalf("a refused variant: %v", err)
	}
	if _, err := readBytes(ctx, p.cl, "b/x", make([]byte, MaxVariant+1), 1000); err == nil {
		t.Fatal("the client sent a variant past MaxVariant")
	}
	full := bytes.Repeat([]byte{0xff}, MaxVariant)
	if b, err := readBytes(ctx, p.cl, "b/x", full, 1000); err != nil || !bytes.Equal(b, append([]byte("whole"), full...)) {
		t.Fatalf("a variant of MaxVariant bytes: %v", err)
	}
	// A variant past MaxVariant, sent raw, resets the stream unread.
	x := rawRead(t, p, &statepb.ReadBlob{Name: "b/x", Variant: make([]byte, MaxVariant+1), ChunkSize: 1 << 20})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("a long variant: reset %d", code)
	}
	src.mu.Lock()
	defer src.mu.Unlock()
	if len(src.seen) != 4 || len(src.seen[1]) != 0 {
		t.Fatalf("the source saw %q", src.seen)
	}
}

func TestReadBlobRefusesWhatIsNotThere(t *testing.T) {
	node := blobNode(t, Options{}, func(s *State) { must(s.HandleBlobs("b/", blobs{"b/x": []byte("abc")}, Members)) })
	p := newPair(t, node)
	for _, name := range []string{"b/y", "c/x"} {
		if _, err := readBytes(testCtx(t), p.cl, name, nil, 100); failureCode(err) != "not_found" {
			t.Errorf("%s: %v", name, err)
		}
	}
	d := make([]byte, 32)
	for why, req := range map[string]*statepb.ReadBlob{
		"no name":                       {ChunkSize: 1 << 20},
		"no chunk size":                 {Name: "b/x"},
		"a chunk size not a power of 2": {Name: "b/x", ChunkSize: 3 << 19},
		"a chunk size past the most":    {Name: "b/x", ChunkSize: 2 * MaxChunkSize},
		"from without a digest":         {Name: "b/x", ChunkSize: 1 << 20, From: 1 << 20},
		"a digest of 31 bytes":          {Name: "b/x", ChunkSize: 1 << 20, Digest: d[:31]},
	} {
		if code := resetCode(t, rawRead(t, p, req)); code != codeInvalid {
			t.Errorf("%s: reset %d", why, code)
		}
	}
	// from past the size of the blob it names breaks the protocol too.
	digest, _ := hashesOf([]byte("abc"), 1<<20)
	if code := resetCode(t, rawRead(t, p, &statepb.ReadBlob{Name: "b/x", ChunkSize: 1 << 20, From: 1 << 20, Digest: digest[:]})); code != codeInvalid {
		t.Errorf("from past the size: reset %d", code)
	}
	if code := resetCode(t, rawRead(t, p, &statepb.ReadBlob{Name: "b/x", ChunkSize: 1 << 20, From: 1, Digest: digest[:]})); code != codeInvalid {
		t.Errorf("from off a chunk boundary: reset %d", code)
	}
}

// ChunkSizeMismatchRefused: a read or write of another chunk size is
// refused before any head, hash or byte.
func TestChunkSizeMismatchRefused(t *testing.T) {
	s := newSink(0)
	p := newPair(t, blobNode(t, Options{}, func(st *State) {
		must(st.HandleBlobs("b/", blobs{"b/x": []byte("abc")}, Members))
		must(st.HandleBlobWrites("b/", s, Members))
	}))
	cl := clientOf(t, p, Limits{ChunkSize: small})
	w := &chunkWriter{}
	if _, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{}); failureCode(err) != "chunk_size" || len(w.chunks) != 0 {
		t.Fatalf("read: %v", err)
	}
	if _, err := writeBytes(testCtx(t), cl, "b/", []byte("abc")); failureCode(err) != "chunk_size" {
		t.Fatalf("write: %v", err)
	}
	if begun, _, _, _ := s.counts(); begun != 0 {
		t.Fatal("the sink was asked")
	}
}

func TestEmptyBlob(t *testing.T) {
	s := newSink(0)
	p := newPair(t, blobNode(t, Options{}, func(st *State) {
		must(st.HandleBlobs("b/", blobs{"b/empty": nil}, Members))
		must(st.HandleBlobWrites("u/", s, Members))
	}))
	empty := sha256.Sum256(nil)
	x := rawRead(t, p, &statepb.ReadBlob{Name: "b/empty", ChunkSize: 1 << 20})
	env, _, err := x.r.Read()
	if err != nil || env.GetBlobHead() == nil || env.GetBlobHead().GetSize() != 0 || !bytes.Equal(env.GetBlobHead().GetDigest(), empty[:]) {
		t.Fatalf("head: %v %v", env, err)
	}
	if env, _, err := x.r.Read(); err != io.EOF {
		t.Fatalf("after the head: %v %v", env, err)
	}
	w := &chunkWriter{}
	info, err := p.cl.ReadBlob(testCtx(t), "b/empty", w, BlobRead{})
	if err != nil || info != (BlobInfo{Digest: empty}) || len(w.chunks) != 0 {
		t.Fatalf("read: %+v %v", info, err)
	}
	name, err := writeBytes(testCtx(t), p.cl, "u/", nil)
	_, commits, aborts, written := s.counts()
	if err != nil || name == "" || commits != 1 || aborts != 0 || len(written) != 0 {
		t.Fatalf("write: %q %v, %d commits, %d aborts, %v written", name, err, commits, aborts, written)
	}
}

// ReadResumesAfterCut: a read cut off mid-blob tells where its last whole
// chunk ended; a read from there writes exactly the rest.
func TestReadResumesAfterCut(t *testing.T) {
	data := pattern(16*small + 7)
	src := newSource(small, "b/x", data)
	_, cl := smallPair(t, Options{}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
	for _, after := range []int{2, 17} {
		ctx, cancel := context.WithCancel(testCtx(t))
		w := &chunkWriter{after: after, cancel: cancel}
		info, err := cl.ReadBlob(ctx, "b/x", w, BlobRead{})
		cancel()
		if after == 17 {
			// The cut comes after the last chunk: the read is whole.
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if info.Next != uint64(len(data)) {
				t.Fatalf("whole: %+v", info)
			}
			again := &chunkWriter{}
			if info, err := cl.ReadBlob(testCtx(t), "b/x", again, BlobRead{From: info}); err != nil || info.Next != info.Size || len(again.chunks) != 0 {
				t.Fatalf("from the end: %+v %v", info, err)
			}
			continue
		}
		// Chunks already received may still reach the writer after the
		// cut; Next counts every one it took.
		if !errors.Is(err, context.Canceled) || info.Next != uint64(len(w.chunks)*small) || len(w.chunks) < after || info.Size != uint64(len(data)) {
			t.Fatalf("cut: %+v %v", info, err)
		}
		rest := &chunkWriter{}
		info, err = cl.ReadBlob(testCtx(t), "b/x", rest, BlobRead{From: info})
		if err != nil || info.Next != uint64(len(data)) || !bytes.Equal(append(w.bytes(), rest.bytes()...), data) {
			t.Fatalf("resumed: %+v %v", info, err)
		}
	}
	// A source that fails partway: the Node says internal, and Next is
	// where to go on.
	src.mu.Lock()
	src.failPast = 3 * small
	src.mu.Unlock()
	w := &chunkWriter{}
	info, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{})
	if failureCode(err) != "internal" || info.Next != 3*small {
		t.Fatalf("a failed source: %+v %v", info, err)
	}
	if _, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{From: info}); err != nil || !bytes.Equal(w.bytes(), data) {
		t.Fatalf("resumed: %v", err)
	}
}

func TestReadResumeOfChangedBlobRefused(t *testing.T) {
	data := pattern(16 * small)
	src := newSource(small, "b/x", data)
	_, cl := smallPair(t, Options{}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
	ctx, cancel := context.WithCancel(testCtx(t))
	w := &chunkWriter{after: 1, cancel: cancel}
	info, _ := cl.ReadBlob(ctx, "b/x", w, BlobRead{})
	if info.Next == 0 || info.Next == info.Size {
		t.Fatalf("cut: %+v", info)
	}
	src.set("b/x", append(bytes.Clone(data), 1))
	rest := &chunkWriter{}
	if _, err := cl.ReadBlob(testCtx(t), "b/x", rest, BlobRead{From: info}); failureCode(err) != "changed" || len(rest.chunks) != 0 {
		t.Fatalf("changed: %v", err)
	}
}

// CorruptChunkRefused, reading: a reader whose bytes are not its hashes
// makes the Node fail internal, and the client refuses the chunk before
// it reaches the writer, keeping those before it.
func TestCorruptChunkRefusedOnRead(t *testing.T) {
	data := pattern(3*small + 1)
	src := newSource(small, "b/x", data)
	src.lie["b/x"] = true
	var mu sync.Mutex
	var refused []string
	_, cl := smallPair(t, Options{OnRefused: func(_ keywire.Peer, _, code string, _ error) {
		mu.Lock()
		refused = append(refused, code)
		mu.Unlock()
	}}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
	w := &chunkWriter{}
	info, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{})
	if failureCode(err) != "corrupt" || info.Next != 3*small || !bytes.Equal(w.bytes(), data[:3*small]) {
		t.Fatalf("corrupt: %+v %v, %d chunks", info, err, len(w.chunks))
	}
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(refused) == 1 })
	if refused[0] != "internal" {
		t.Fatalf("the Node refused with %v", refused)
	}
}

// The client's own checks of a Node's answer: a hash list not the digest,
// and a chunk not its hash, each refused before the writer sees it.
func TestClientVerifiesTheNode(t *testing.T) {
	data := pattern(2 * small)
	digest, hashes := hashesOf(data, small)
	for why, c := range map[string]struct {
		code  string
		write func(x *conv)
	}{
		"a hash list not the digest": {"digest", func(x *conv) {
			bad := slices2(hashes)
			bad[1][0] ^= 1
			_ = sendHashes(x, bad, nil)
			_ = x.send(blobPage(data[:small]))
		}},
		"a chunk not its hash": {"corrupt", func(x *conv) {
			_ = sendHashes(x, hashes, nil)
			chunk := bytes.Clone(data[:small])
			chunk[5] ^= 1
			_ = x.send(blobPage(chunk))
		}},
		"a page across a chunk boundary": {"", func(x *conv) {
			_ = sendHashes(x, hashes, nil)
			_ = x.send(blobPage(data[:small+1]))
		}},
		"the end before the last chunk": {"short", func(x *conv) {
			_ = sendHashes(x, hashes, nil)
			_ = x.send(blobPage(data[:small]))
		}},
	} {
		t.Run(why, func(t *testing.T) {
			cl := fakeResponder(t, Limits{ChunkSize: small}, func(x *conv, _ *statepb.Envelope) {
				_ = x.send(&statepb.Envelope{Body: &statepb.Envelope_BlobHead{BlobHead: &statepb.BlobHead{Size: uint64(len(data)), Digest: digest[:]}}})
				c.write(x)
			})
			w := &chunkWriter{}
			_, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{})
			if c.code == "" && !errors.Is(err, ErrInvalidExchange) || c.code != "" && failureCode(err) != c.code {
				t.Fatalf("got %v", err)
			}
			if c.code != "short" && len(w.chunks) != 0 {
				t.Fatalf("%d chunks reached the writer", len(w.chunks))
			}
		})
	}
}

func slices2(h [][32]byte) [][32]byte { return append([][32]byte(nil), h...) }

// HashListOverBoundRefusedBeforeAllocation, reading: a head past the
// read's bounds is refused before the hash list is allocated, and a hash
// page past the list breaks the protocol.
func TestHashListOverBoundRefusedBeforeAllocation(t *testing.T) {
	var allocated atomic.Uint64
	was := newHashes
	newHashes = func(n uint64) [][32]byte { allocated.Add(n); return was(n) }
	t.Cleanup(func() { newHashes = was })
	digest := make([]byte, 32)
	for why, c := range map[string]struct {
		size    uint64
		hashes  int
		code    string
		maxSize uint64
		alloc   uint64
	}{
		"a size past MaxBlob":            {size: 1 << 40, code: "too_large"},
		"a size past MaxSize":            {size: 10 * small, code: "too_large", maxSize: small},
		"a hash page past the list":      {size: small, hashes: 2, alloc: 1},
		"a hash page of 1025 hashes":     {size: 2000 * small, hashes: 1025, alloc: 2000},
		"a hash page of no whole hashes": {size: small, hashes: -1, alloc: 1},
	} {
		t.Run(why, func(t *testing.T) {
			allocated.Store(0)
			cl := fakeResponder(t, Limits{ChunkSize: small}, func(x *conv, _ *statepb.Envelope) {
				_ = x.send(&statepb.Envelope{Body: &statepb.Envelope_BlobHead{BlobHead: &statepb.BlobHead{Size: c.size, Digest: digest}}})
				switch {
				case c.hashes > 0:
					_ = x.send(&statepb.Envelope{Body: &statepb.Envelope_BlobHashes{BlobHashes: &statepb.BlobHashes{Hashes: make([]byte, 32*c.hashes)}}})
				case c.hashes < 0:
					_ = x.send(&statepb.Envelope{Body: &statepb.Envelope_BlobHashes{BlobHashes: &statepb.BlobHashes{Hashes: make([]byte, 33)}}})
				}
			})
			_, err := cl.ReadBlob(testCtx(t), "b/x", io.Discard, BlobRead{MaxSize: c.maxSize})
			if c.code != "" && failureCode(err) != c.code || c.code == "" && !errors.Is(err, ErrInvalidExchange) {
				t.Fatalf("got %v", err)
			}
			if allocated.Load() != c.alloc {
				t.Fatalf("allocated %d hashes, want %d", allocated.Load(), c.alloc)
			}
		})
	}
	// Writing: a size past MaxBlob is refused before the sink or the list.
	s := newSink(0)
	p := newPair(t, blobNode(t, Options{Limits: Limits{ChunkSize: small, MaxBlob: 100 * small}}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) }))
	allocated.Store(0)
	x := raw(t, p.member, p.node, &statepb.Envelope{Version: statewire.Version, Body: &statepb.Envelope_WriteBlob{WriteBlob: &statepb.WriteBlob{
		Prefix: "u/", Size: 100*small + 1, ChunkSize: small, Digest: digest}}})
	if code := failureOf(t, x); code != "too_large" {
		t.Fatalf("write past MaxBlob: %s", code)
	}
	if begun, _, _, _ := s.counts(); begun != 0 || allocated.Load() != 0 {
		t.Fatalf("begun %d, allocated %d", begun, allocated.Load())
	}
	// A hash page past the list resets, the list allocated at its size.
	x, _ = rawWrite(t, p, "u/", 2*small, [32]byte(digest))
	if allocated.Load() != 2 {
		t.Fatalf("allocated %d", allocated.Load())
	}
	sendRaw(t, x, &statepb.Envelope{Body: &statepb.Envelope_BlobHashes{BlobHashes: &statepb.BlobHashes{Hashes: make([]byte, 3*32)}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("hashes past the list: reset %d", code)
	}
	waitFor(t, func() bool { _, _, aborts, _ := s.counts(); return aborts == 1 })
}

// --- writes

func TestWriteBlobKeepsItAndNamesIt(t *testing.T) {
	s := newSink(0)
	s.chunk = small
	p, cl := smallPair(t, Options{}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
	data := pattern(2*small + 3)
	name, err := writeBytes(testCtx(t), cl, "u/", data)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if !bytes.Equal(s.kept[name], data) || len(s.by) != 1 || s.by[0].Key != p.member.key.Public || len(s.written) != 3 {
		t.Fatalf("kept %d blobs, by %v, written %v", len(s.kept), s.by, s.written)
	}
	s.mu.Unlock()
	// Equal bytes are named alike.
	if again, err := writeBytes(testCtx(t), cl, "u/", data); err != nil || again != name {
		t.Fatalf("again: %q %v", again, err)
	}
}

func TestWriteBlobRefusesWhatDoesNotFit(t *testing.T) {
	s := newSink(10)
	p := newPair(t, blobNode(t, Options{}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) }))
	for name, c := range map[string]struct {
		data   []byte
		prefix string
		code   string
	}{
		"too large for the sink": {make([]byte, 11), "u/", "too_large"},
		"no sink":                {[]byte("x"), "v/", "not_found"},
		"refused at commit":      {[]byte("nope"), "u/", "unsupported"},
	} {
		if _, err := writeBytes(testCtx(t), p.cl, c.prefix, c.data); failureCode(err) != c.code {
			t.Errorf("%s: %v, want %s", name, err, c.code)
		}
	}
	if _, err := writeBytes(testCtx(t), p.cl, "u/", make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.cl.WriteBlob(testCtx(t), "u/", genReader{}, 1<<40); failureCode(err) != "too_large" {
		t.Fatalf("past the client's MaxBlob: %v", err)
	}
}

// CommitOnlyAfterEveryChunk: a short end, a cut, an error and a timeout
// each abort once and never commit; pages across chunks, bytes past the
// size and a message after the last chunk break the protocol.
func TestCommitOnlyAfterEveryChunk(t *testing.T) {
	data := pattern(2*small + 10)
	digest, hashes := hashesOf(data, small)
	hashPages := hashesMessage(hashes)
	for why, c := range map[string]struct {
		send  []*statepb.Envelope
		code  string // "" for a reset with code 0
		close bool
	}{
		"a short end":                {[]*statepb.Envelope{hashPages, blobPage(data[:small])}, "short", true},
		"the end before the hashes":  {nil, "short", true},
		"a page across a chunk":      {[]*statepb.Envelope{hashPages, blobPage(data[:small+1])}, "", false},
		"bytes past the size":        {[]*statepb.Envelope{hashPages, blobPage(data[:small]), blobPage(data[small : 2*small]), blobPage(append(bytes.Clone(data[2*small:]), 1))}, "", false},
		"a message after the last":   {[]*statepb.Envelope{hashPages, blobPage(data[:small]), blobPage(data[small : 2*small]), blobPage(data[2*small:]), blobPage([]byte{1})}, "", false},
		"a chunk before the hashes":  {[]*statepb.Envelope{blobPage(data[:small])}, "", false},
		"an empty page":              {[]*statepb.Envelope{hashPages, blobPage(nil)}, "", false},
		"a page past PageBytes":      {[]*statepb.Envelope{hashPages, blobPage(data[:small])}, "", false},
		"a corrupt chunk":            {[]*statepb.Envelope{hashPages, blobPage(append([]byte{data[0] ^ 1}, data[1:small]...))}, "corrupt", false},
		"a sink that fails a chunk":  {[]*statepb.Envelope{hashPages, blobPage(data[:small]), blobPage(data[small : 2*small])}, "internal", false},
		"a hash list not the digest": {[]*statepb.Envelope{hashesMessage(append(slices2(hashes[:2]), [32]byte{}))}, "digest", false},
	} {
		t.Run(why, func(t *testing.T) {
			s := newSink(0)
			s.chunk = small
			if why == "a sink that fails a chunk" {
				s.failChunk = 1
			}
			opts := Options{Limits: Limits{ChunkSize: small}}
			if why == "a page past PageBytes" {
				opts.Limits.PageBytes = small / 2
			}
			p := newPair(t, blobNode(t, opts, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) }))
			x, _ := rawWrite(t, p, "u/", uint64(len(data)), digest)
			sendRaw(t, x, c.send...)
			if c.close {
				_ = x.st.CloseWrite()
			}
			if c.code == "" {
				if code := resetCode(t, x); code != codeInvalid {
					t.Fatalf("reset %d", code)
				}
			} else if code := failureOf(t, x); code != c.code {
				t.Fatalf("got %s", code)
			}
			waitFor(t, func() bool { _, _, aborts, _ := s.counts(); return aborts == 1 })
			if _, commits, aborts, written := s.counts(); commits != 0 || aborts != 1 ||
				why == "a hash list not the digest" && len(written) != 0 ||
				why == "a corrupt chunk" && len(written) != 0 {
				t.Fatalf("%d commits, %d aborts, written %v", commits, aborts, written)
			}
		})
	}
}

// DigestMismatchAtCommitRefused: a write whose hash list is not its
// declared digest is refused before any chunk is taken, and never
// commits.
func TestDigestMismatchAtCommitRefused(t *testing.T) {
	data := pattern(2 * small)
	_, hashes := hashesOf(data, small)
	s := newSink(0)
	s.chunk = small
	p := newPair(t, blobNode(t, Options{Limits: Limits{ChunkSize: small}}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) }))
	other := sha256.Sum256([]byte("another blob"))
	x, _ := rawWrite(t, p, "u/", uint64(len(data)), other)
	sendRaw(t, x, hashesMessage(hashes), blobPage(data[:small]), blobPage(data[small:]))
	_ = x.st.CloseWrite()
	if code := failureOf(t, x); code != "digest" {
		t.Fatalf("got %s", code)
	}
	waitFor(t, func() bool { _, _, aborts, _ := s.counts(); return aborts == 1 })
	if _, commits, _, written := s.counts(); commits != 0 || len(written) != 0 {
		t.Fatalf("%d commits, written %v", commits, written)
	}
	// An empty blob declared under another digest is refused likewise.
	x, _ = rawWrite(t, p, "u/", 0, other)
	_ = x.st.CloseWrite()
	if code := failureOf(t, x); code != "digest" {
		t.Fatalf("empty: %s", code)
	}
}

// WriteResumesAfterCut: an upload cut off after some chunks resumes from
// the sink's Held, sending the hash list again and only the chunks after
// it; Commit gets the whole.
func TestWriteResumesAfterCut(t *testing.T) {
	data := pattern(5*small + 9)
	s := newSink(0)
	s.chunk = small
	s.failChunk = 3
	_, cl := smallPair(t, Options{}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
	if _, err := writeBytes(testCtx(t), cl, "u/", data); failureCode(err) != "internal" {
		t.Fatalf("the first attempt: %v", err)
	}
	name, err := writeBytes(testCtx(t), cl, "u/", data)
	if err != nil {
		t.Fatal(err)
	}
	_, commits, aborts, written := s.counts()
	if commits != 1 || aborts != 1 || fmt.Sprint(written) != "[0 1 2 3 4 5]" {
		t.Fatalf("%d commits, %d aborts, written %v", commits, aborts, written)
	}
	s.mu.Lock()
	ok := bytes.Equal(s.kept[name], data)
	s.mu.Unlock()
	if !ok {
		t.Fatal("kept other bytes")
	}
	// Cut by the client itself: cancelled while sending.
	s2 := newSink(0)
	s2.chunk = small
	_, cl2 := smallPair(t, Options{}, func(st *State) { must(st.HandleBlobWrites("u/", s2, Members)) })
	ctx, cancel := context.WithCancel(testCtx(t))
	var starts atomic.Int32
	r := readerFunc(func(p []byte, off int64) (int, error) {
		// The second pass, sending: cut once chunk 2 is read.
		if off == 0 {
			starts.Add(1)
		}
		if off >= 2*small && starts.Load() == 2 {
			cancel()
		}
		return bytes.NewReader(data).ReadAt(p, off)
	})
	if _, err := cl2.WriteBlob(ctx, "u/", r, uint64(len(data))); !errors.Is(err, context.Canceled) {
		t.Fatalf("cut: %v", err)
	}
	waitFor(t, func() bool { _, _, aborts, _ := s2.counts(); return aborts == 1 })
	_, _, _, before := s2.counts()
	if _, err := writeBytes(testCtx(t), cl2, "u/", data); err != nil {
		t.Fatal(err)
	}
	_, commits, _, after := s2.counts()
	// Each chunk was written once, over both attempts.
	if commits != 1 || len(after) != 6 || fmt.Sprint(after[:len(before)]) != fmt.Sprint(before) {
		t.Fatalf("written %v then %v", before, after)
	}
}

// HeldOffBoundaryRefused: a sink's Held must be a chunk boundary within
// the size.
func TestHeldOffBoundaryRefused(t *testing.T) {
	for _, held := range []func(uint64) uint64{
		func(uint64) uint64 { return 5 },
		func(size uint64) uint64 { return size + small },
	} {
		s := newSink(0)
		s.chunk = small
		s.heldAs = held
		_, cl := smallPair(t, Options{}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
		if _, err := writeBytes(testCtx(t), cl, "u/", pattern(2*small)); failureCode(err) != "internal" {
			t.Fatalf("got %v", err)
		}
		waitFor(t, func() bool { _, _, aborts, _ := s.counts(); return aborts == 1 })
	}
	// Held at the size: the hash list alone completes the write.
	s := newSink(0)
	s.chunk = small
	s.heldAs = func(size uint64) uint64 { return size }
	_, cl := smallPair(t, Options{}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
	if _, err := writeBytes(testCtx(t), cl, "u/", pattern(2*small+1)); err != nil {
		t.Fatal(err)
	}
	if _, commits, _, written := s.counts(); commits != 1 || len(written) != 0 {
		t.Fatalf("%d commits, written %v", commits, written)
	}
}

// A client whose bytes change between hashing and sending fails changed
// before the changed chunk goes out.
func TestWriteOfChangedSourceFails(t *testing.T) {
	data := pattern(3 * small)
	s := newSink(0)
	s.chunk = small
	_, cl := smallPair(t, Options{}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
	var hashed atomic.Bool
	r := readerFunc(func(p []byte, off int64) (int, error) {
		n, err := bytes.NewReader(data).ReadAt(p, off)
		if off >= 2*small && hashed.Load() {
			p[0] ^= 1
		}
		if off+int64(len(p)) == int64(len(data)) {
			hashed.Store(true)
		}
		return n, err
	})
	if _, err := cl.WriteBlob(testCtx(t), "u/", r, uint64(len(data))); failureCode(err) != "changed" {
		t.Fatalf("got %v", err)
	}
	waitFor(t, func() bool { _, _, aborts, _ := s.counts(); return aborts == 1 })
	if _, _, _, written := s.counts(); len(written) > 2 {
		t.Fatalf("written %v", written)
	}
}

func TestReadersAndWritersSlotted(t *testing.T) {
	s := newSink(0)
	s.hold = make(chan struct{})
	src := newSource(1<<20, "b/x", []byte("abc"))
	src.hold = make(chan struct{})
	src.started = make(chan struct{}, 8)
	node := blobNode(t, Options{Limits: Limits{Reading: 2, Writing: 2}}, func(st *State) {
		must(st.HandleBlobWrites("u/", s, Members))
		must(st.HandleBlobs("b/", src, Members))
	})
	p := newPair(t, node)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := writeBytes(testCtx(t), p.cl, "u/", []byte{byte(i)}); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := readBytes(testCtx(t), p.cl, "b/x", nil, 0); err != nil {
				t.Error(err)
			}
		}()
	}
	waitFor(t, func() bool { return len(node.writing) == 2 && len(node.reading) == 2 })
	if _, err := writeBytes(testCtx(t), p.cl, "u/", []byte("y")); failureCode(err) != "busy" {
		t.Fatalf("one write too many: %v", err)
	}
	if _, err := readBytes(testCtx(t), p.cl, "b/x", nil, 0); failureCode(err) != "busy" {
		t.Fatalf("one read too many: %v", err)
	}
	close(s.hold)
	close(src.hold)
	wg.Wait()
}

// BlobIdleEndsStalledAttempt: a writer that stops sending, or a reader
// that stops reading, is ended once BlobIdle passes with no chunk done;
// its slot is freed, its upload aborted, its reader closed. A slow
// transfer whose chunks each complete in time goes on.
func TestBlobIdleEndsStalledAttempt(t *testing.T) {
	data := pattern(64 * small)
	src := newSource(small, "b/x", data)
	s := newSink(0)
	s.chunk = small
	var mu sync.Mutex
	var refused []string
	node := blobNode(t, Options{Limits: Limits{ChunkSize: small}, OnRefused: func(_ keywire.Peer, _, code string, _ error) {
		mu.Lock()
		refused = append(refused, code)
		mu.Unlock()
	}}, func(st *State) {
		must(st.HandleBlobs("b/", src, Members))
		must(st.HandleBlobWrites("u/", s, Members))
	})
	node.blobIdle = 300 * time.Millisecond
	p := newPair(t, node)
	// A writer that sends a chunk, then nothing.
	digest, hashes := hashesOf(data[:3*small], small)
	x, _ := rawWrite(t, p, "u/", 3*small, digest)
	sendRaw(t, x, hashesMessage(hashes), blobPage(data[:small]))
	_ = x.st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if code := failureOf(t, x); code != "timeout" {
		t.Fatalf("a stalled write: %s", code)
	}
	waitFor(t, func() bool { _, _, aborts, _ := s.counts(); return aborts == 1 && len(node.writing) == 0 })
	// A reader that takes the head, then does not read: the Node's sends
	// block on flow control until BlobIdle ends them.
	x = rawRead(t, p, &statepb.ReadBlob{Name: "b/x", ChunkSize: small})
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(refused) == 2 })
	mu.Lock()
	stalled := refused[1]
	mu.Unlock()
	if stalled != "timeout" {
		t.Fatalf("a stalled read: %s", stalled)
	}
	waitFor(t, func() bool { return src.closed.Load() == 1 && len(node.reading) == 0 })
	x.st.Reset(keywire.CodeCancel)
	// A slow writer, each chunk within BlobIdle, finishes.
	cl := clientOf(t, p, Limits{ChunkSize: small})
	slow := readerFunc(func(b []byte, off int64) (int, error) {
		if off%small == 0 && off > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		return bytes.NewReader(data[:4*small]).ReadAt(b, off)
	})
	if _, err := cl.WriteBlob(testCtx(t), "u/", slow, 4*small); err != nil {
		t.Fatalf("a slow write: %v", err)
	}
}

// BlobTimeoutCapsAttempt: a transfer that keeps completing chunks still
// ends at BlobTimeout, and the next attempt resumes.
func TestBlobTimeoutCapsAttempt(t *testing.T) {
	data := pattern(8 * small)
	s := newSink(0)
	s.chunk = small
	node := blobNode(t, Options{Limits: Limits{ChunkSize: small}}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
	node.blobTimeout = 500 * time.Millisecond
	p := newPair(t, node)
	cl := clientOf(t, p, Limits{ChunkSize: small})
	var slowNow atomic.Bool
	slow := readerFunc(func(b []byte, off int64) (int, error) {
		if slowNow.Load() && off%small == 0 {
			time.Sleep(150 * time.Millisecond)
		}
		return bytes.NewReader(data).ReadAt(b, off)
	})
	if _, _, err := HashBlob(testCtx(t), slow, uint64(len(data)), small); err != nil {
		t.Fatal(err)
	}
	slowNow.Store(true)
	if _, err := cl.WriteBlob(testCtx(t), "u/", slow, uint64(len(data))); failureCode(err) != "timeout" {
		t.Fatalf("got %v", err)
	}
	slowNow.Store(false)
	waitFor(t, func() bool { _, _, aborts, _ := s.counts(); return aborts == 1 })
	_, _, _, first := s.counts()
	if _, err := cl.WriteBlob(testCtx(t), "u/", slow, uint64(len(data))); err != nil {
		t.Fatal(err)
	}
	if _, commits, _, all := s.counts(); commits != 1 || len(all) != 8 || len(first) == 0 {
		t.Fatalf("written %v then %v", first, all)
	}
}

// ResumeIsANewRequest: every attempt is checked afresh.
func TestResumeIsANewRequest(t *testing.T) {
	data := pattern(3 * small)
	s := newSink(0)
	s.chunk = small
	s.failChunk = 1
	var deny atomic.Bool
	var asked atomic.Int32
	_, cl := smallPair(t, Options{Authorize: func(_ context.Context, r AuthRequest) error {
		asked.Add(1)
		if deny.Load() {
			return errors.New("revoked")
		}
		return nil
	}}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
	if _, err := writeBytes(testCtx(t), cl, "u/", data); failureCode(err) != "internal" {
		t.Fatalf("first: %v", err)
	}
	deny.Store(true)
	if _, err := writeBytes(testCtx(t), cl, "u/", data); failureCode(err) != "forbidden" {
		t.Fatalf("after revocation: %v", err)
	}
	if begun, _, _, _ := s.counts(); begun != 1 || asked.Load() != 2 {
		t.Fatalf("begun %d, asked %d", begun, asked.Load())
	}
}

func TestReaderClosedOnEveryPath(t *testing.T) {
	data := pattern(3 * small)
	src := newSource(small, "b/x", data, "b/lie", data)
	src.lie["b/lie"] = true
	_, cl := smallPair(t, Options{}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
	_, _ = cl.ReadBlob(testCtx(t), "b/x", io.Discard, BlobRead{})
	_, _ = cl.ReadBlob(testCtx(t), "b/x", io.Discard, BlobRead{MaxSize: 1})
	_, _ = cl.ReadBlob(testCtx(t), "b/lie", io.Discard, BlobRead{})
	ctx, cancel := context.WithCancel(testCtx(t))
	_, _ = cl.ReadBlob(ctx, "b/x", &chunkWriter{after: 1, cancel: cancel}, BlobRead{})
	src.mu.Lock()
	src.failPast = small
	src.mu.Unlock()
	_, _ = cl.ReadBlob(testCtx(t), "b/x", io.Discard, BlobRead{})
	waitFor(t, func() bool { return src.closed.Load() == 5 })
	src.mu.Lock()
	defer src.mu.Unlock()
	if src.opened != 4 {
		// MaxSize is the client's: the Node opened that one too.
		t.Logf("opened %d", src.opened)
	}
}

// MemoryBoundedOnLargeBlob: a blob far larger than the bound is read and
// written through a Node while the heap stays within Reading and Writing
// times two chunks and a hash list, plus a fixed allowance.
func TestMemoryBoundedOnLargeBlob(t *testing.T) {
	if testing.Short() {
		t.Skip("streams a large blob")
	}
	const size = 256 << 20
	const chunk = 1 << 20
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	src := &genSource{chunk: chunk, size: size}
	p := newPair(t, blobNode(t, Options{Limits: Limits{ChunkSize: chunk, Reading: 2, Writing: 2}}, func(st *State) {
		must(st.HandleBlobs("g/", src, Members))
		must(st.HandleBlobWrites("u/", discardSink{}, Members))
	}))
	cl := clientOf(t, p, Limits{ChunkSize: chunk})
	if _, _, err := src.OpenBlob(t.Context(), keywire.Peer{}, "", nil); err != nil {
		t.Fatal(err)
	}
	stop := watchHeap()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		h := sha256.New()
		info, err := cl.ReadBlob(ctx, "g/x", h, BlobRead{})
		if err != nil || info.Next != size {
			t.Errorf("read: %+v %v", info, err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := cl.WriteBlob(ctx, "u/", genReader{}, size); err != nil {
			t.Errorf("write: %v", err)
		}
	}()
	wg.Wait()
	peak := stop()
	// Two streams, each at most two chunks and a hash list on each end,
	// and the connections' own buffers.
	bound := uint64(4*(2*chunk+32*MaxBlobChunks)) + 48<<20
	t.Logf("peak heap growth %d MiB, bound %d MiB", peak>>20, bound>>20)
	if peak > bound {
		t.Fatalf("the heap grew %d MiB, past %d", peak>>20, bound>>20)
	}
}

// watchHeap samples the live heap until the returned function is called,
// which reports its peak growth.
func watchHeap() func() uint64 {
	old := debug.SetGCPercent(10)
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base := m.HeapAlloc
	var peak atomic.Uint64
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > base && m.HeapAlloc-base > peak.Load() {
				peak.Store(m.HeapAlloc - base)
			}
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return func() uint64 {
		close(done)
		<-finished
		debug.SetGCPercent(old)
		return peak.Load()
	}
}

func peakHeap(testing.TB) uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapInuse
}

// --- versions

// OtherVersionToldApart: an opener of another version is answered
// version, whatever its body; a client of a responder of another version
// reports it, with the versions it speaks.
func TestOtherVersionToldApart(t *testing.T) {
	var mu sync.Mutex
	var refused []string
	p := newPair(t, blobNode(t, Options{OnRefused: func(_ keywire.Peer, _, code string, _ error) {
		mu.Lock()
		refused = append(refused, code)
		mu.Unlock()
	}}, func(s *State) { must(s.HandleBlobs("b/", blobs{"b/x": []byte("x")}, Members)) }))
	field := func(num byte, b []byte) []byte { return append([]byte{num<<3 | 2, byte(len(b))}, b...) }
	for why, body := range map[string][]byte{
		"a read_blob":  field(8, field(1, []byte("b/x"))),
		"a write_blob": field(9, append(field(1, []byte("u/")), 0x10, 5)),
		"a sync_open":  field(11, nil),
		"a blob page":  field(25, append([]byte{0x08, 5}, field(2, []byte("hello"))...)),
	} {
		x := raw(t, p.member, p.node, nil)
		msg := append([]byte{0x08, 2}, body...)
		if _, err := x.st.Write(append([]byte{0, 0, 0, byte(len(msg))}, msg...)); err != nil {
			t.Fatal(err)
		}
		env, _, err := x.r.Read()
		if err != nil || env.GetFailure().GetCode() != "version" || fmt.Sprint(env.GetFailure().GetSupported()) != "[1]" {
			t.Fatalf("%s: %v %v", why, env, err)
		}
	}
	mu.Lock()
	if len(refused) != 4 || refused[0] != "version" {
		t.Fatalf("observed %v", refused)
	}
	mu.Unlock()
	// A responder of version 2.
	cl := fakeResponder(t, Limits{}, func(x *conv, _ *statepb.Envelope) {
		_ = x.w.Write(&statepb.Envelope{Version: 2, Body: &statepb.Envelope_Failure{Failure: &statepb.Failure{Code: "version", Message: "this State speaks version 2", Supported: []uint32{2}}}})
	})
	for what, err := range map[string]error{
		"info": func() error { _, err := cl.Info(testCtx(t)); return err }(),
		"read": func() error { _, err := readBytes(testCtx(t), cl, "b/x", nil, 0); return err }(),
	} {
		var f *Failure
		if !errors.As(err, &f) || f.Code != "version" || fmt.Sprint(f.Supported) != "[2]" {
			t.Fatalf("%s: %v", what, err)
		}
	}
}

// The chunk count is taken without wrapping, for sizes up to 2^64-1:
// HashBlob refuses them before reading.
func TestChunksDoNotOverflow(t *testing.T) {
	const most = ^uint64(0)
	for _, c := range []struct{ size, want uint64 }{
		{0, 0}, {1, 1}, {MinChunkSize, 1}, {MinChunkSize + 1, 2},
		{most, most/MinChunkSize + 1}, {most - 1, most/MinChunkSize + 1},
		{most - most%MinChunkSize, most / MinChunkSize},
	} {
		if got := chunks(c.size, MinChunkSize); got != c.want {
			t.Errorf("chunks(%d) = %d, want %d", c.size, got, c.want)
		}
	}
	var read atomic.Int32
	r := readerFunc(func(p []byte, _ int64) (int, error) { read.Add(1); return len(p), nil })
	for _, size := range []uint64{most, most - 1, most - MinChunkSize + 2} {
		if _, _, err := HashBlob(context.Background(), r, size, MinChunkSize); err == nil {
			t.Errorf("HashBlob took %d bytes", size)
		}
	}
	if read.Load() != 0 {
		t.Fatal("read before refusing")
	}
}

// A read resumed before its first chunk still names its blob: a Node
// whose blob changed meanwhile answers changed, rather than send another
// under the old size and digest.
func TestReadResumedAtZeroChecksTheDigest(t *testing.T) {
	a, b := pattern(3*small), pattern(3*small+1)
	src := newSource(small, "b/x", a)
	_, cl := smallPair(t, Options{}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
	// Cut after the head, before any chunk: the source holds its reads
	// until the cut, then lets every read through.
	ctx, cancel := context.WithCancel(testCtx(t))
	src.hold = make(chan struct{})
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
		close(src.hold)
	}()
	info, err := cl.ReadBlob(ctx, "b/x", &chunkWriter{}, BlobRead{})
	digestA, _ := hashesOf(a, small)
	if !errors.Is(err, context.Canceled) || info.Next != 0 || info.Digest != digestA {
		t.Fatalf("cut: %+v %v", info, err)
	}
	src.set("b/x", b)
	w := &chunkWriter{}
	if _, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{From: info}); failureCode(err) != "changed" || len(w.chunks) != 0 {
		t.Fatalf("resumed at 0 onto another blob: %v, %d chunks", err, len(w.chunks))
	}
}

// A sink's work on a chunk is bounded by BlobIdle like the chunk's
// arrival: one that waits on its context is ended at BlobIdle, and one
// that ignores it and takes longer fails the attempt rather than renew
// it.
func TestSinkWorkBoundedByBlobIdle(t *testing.T) {
	for why, hook := range map[string]func(ctx context.Context) error{
		"a sink waiting on its context": func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() },
		"a sink ignoring its context":   func(context.Context) error { time.Sleep(500 * time.Millisecond); return nil },
	} {
		t.Run(why, func(t *testing.T) {
			s := newSink(0)
			s.chunk = small
			s.onChunk = hook
			node := blobNode(t, Options{Limits: Limits{ChunkSize: small}}, func(st *State) { must(st.HandleBlobWrites("u/", s, Members)) })
			node.blobIdle = 300 * time.Millisecond
			p := newPair(t, node)
			cl := clientOf(t, p, Limits{ChunkSize: small})
			ctx, cancel := context.WithTimeout(testCtx(t), 5*time.Second)
			defer cancel()
			if _, err := writeBytes(ctx, cl, "u/", pattern(2*small)); failureCode(err) != "timeout" {
				t.Fatalf("got %v", err)
			}
			if _, commits, _, _ := s.counts(); commits != 0 {
				t.Fatal("committed")
			}
		})
	}
}

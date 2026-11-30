package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/internal/statepb"
)

// Blobs are streamed in chunks of Limits.ChunkSize, each verified
// against its SHA-256 before it is handed on; a blob's digest is SHA-256
// of its chunks' hashes (spec/state.md, section 2.9).
const (
	// MaxVariant bounds a blob read's variant, in bytes.
	MaxVariant = 64
	// MaxBlobChunks bounds the chunks of one blob, so a hash list is at
	// most 2 MiB.
	MaxBlobChunks = 65536
	// MinChunkSize and MaxChunkSize bound Limits.ChunkSize.
	MinChunkSize = 64 << 10
	MaxChunkSize = 16 << 20
	// hashPage is the most hashes one BlobHashes message carries.
	hashPage = 1024
)

// BlobSource serves blobs: bytes that rows name rather than hold.
type BlobSource interface {
	// OpenBlob opens blob name for peer, in the form variant names:
	// variant is the application's, at most MaxVariant bytes, empty for
	// the blob as kept (a smaller copy of a picture, a page of a document,
	// what the application defines). ok is false if there is none; a
	// *Rejection refuses peer, or the variant.
	OpenBlob(ctx context.Context, peer keywire.Peer, name string, variant []byte) (r BlobReader, ok bool, err error)
}

// A BlobReader is one blob as a source serves it. The State uses it from
// one goroutine and closes it once, on every path.
type BlobReader interface {
	Size() uint64
	// Digest is SHA-256 of Hashes, concatenated.
	Digest() [32]byte
	// Hashes is the blob's hash list at the State's ChunkSize:
	// ceil(Size/ChunkSize) SHA-256 hashes, one per chunk, in order. It is
	// asked once, before any byte is sent; HashBlob makes one.
	Hashes() [][32]byte
	// ReadAt is asked chunk by chunk, in order, from the offset the
	// client asked.
	io.ReaderAt
	io.Closer
}

// BlobSink keeps blobs clients write.
type BlobSink interface {
	// BeginBlob starts, or takes up again, peer's upload under prefix of
	// size bytes whose digest is digest, within the State's own
	// Limits.MaxBlob. A *Rejection refuses it (with too_large for a
	// bound of the sink's own, or busy).
	BeginBlob(ctx context.Context, peer keywire.Peer, prefix string, size uint64, digest [32]byte) (BlobUpload, error)
}

// A BlobUpload is one attempt at an upload. The State calls Held once,
// then WriteChunk for each chunk from Held on, then Commit or Abort, never
// both, one call at a time.
type BlobUpload interface {
	// Held is how many bytes the sink already keeps, verified, from an
	// earlier attempt with the same size and digest: a multiple of
	// ChunkSize, or the size.
	Held() uint64
	// WriteChunk keeps chunk index, verified against its hash; data is
	// valid only for the call.
	WriteChunk(ctx context.Context, index uint64, data []byte) error
	// Commit names the blob, once every chunk is verified, naming equal
	// bytes alike. hashes is its hash list, valid only for the call. A
	// *Rejection refuses it.
	Commit(ctx context.Context, hashes [][32]byte) (name string, err error)
	// Abort ends an attempt that will not commit; what the sink keeps of
	// it, for a later attempt, is its own choice.
	Abort(ctx context.Context)
}

// chunks is how many chunks a blob of size bytes has, for any size: the
// ceiling is taken without adding first, which would wrap past 2^64-1.
func chunks(size uint64, chunkSize int) uint64 {
	c := uint64(chunkSize)
	n := size / c
	if size%c != 0 {
		n++
	}
	return n
}

// validChunkSize reports whether c is a chunk size the protocol takes.
func validChunkSize(c uint64) bool {
	return c >= MinChunkSize && c <= MaxChunkSize && c&(c-1) == 0
}

// BlobDigest is SHA-256 of hashes, concatenated: the digest of a blob
// whose hash list they are.
func BlobDigest(hashes [][32]byte) [32]byte {
	h := sha256.New()
	for i := range hashes {
		h.Write(hashes[i][:])
	}
	return [32]byte(h.Sum(nil))
}

// newHashes allocates a hash list of n hashes; tests watch it.
var newHashes = func(n uint64) [][32]byte { return make([][32]byte, n) }

// HashBlob reads size bytes of r once, a page at a time, and returns
// their digest and hash list at chunkSize. It refuses a chunk size out
// of bounds, or more than MaxBlobChunks chunks, before reading.
func HashBlob(ctx context.Context, r io.ReaderAt, size uint64, chunkSize int) (digest [32]byte, hashes [][32]byte, err error) {
	if !validChunkSize(uint64(chunkSize)) {
		return digest, nil, fmt.Errorf("keywire: a blob chunk size is a power of two from %d to %d", MinChunkSize, MaxChunkSize)
	}
	n := chunks(size, chunkSize)
	if n > MaxBlobChunks {
		return digest, nil, fmt.Errorf("keywire: a blob of %d bytes has more than %d chunks of %d", size, MaxBlobChunks, chunkSize)
	}
	hashes = newHashes(n)
	buf := make([]byte, min(uint64(chunkSize), size, 64<<10))
	h := sha256.New()
	for i := range n {
		h.Reset()
		start := i * uint64(chunkSize)
		end := min(start+uint64(chunkSize), size)
		for off := start; off < end; {
			if err := ctx.Err(); err != nil {
				return digest, nil, err
			}
			p := buf[:min(uint64(len(buf)), end-off)]
			if err := readFull(r, p, off); err != nil {
				return digest, nil, err
			}
			h.Write(p)
			off += uint64(len(p))
		}
		hashes[i] = [32]byte(h.Sum(nil))
	}
	return BlobDigest(hashes), hashes, nil
}

// readFull reads len(p) bytes of r at off.
func readFull(r io.ReaderAt, p []byte, off uint64) error {
	n, err := r.ReadAt(p, int64(off))
	if n == len(p) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// hashesBytes is the BlobHashes message of hashes.
func hashesMessage(hashes [][32]byte) *statepb.Envelope {
	b := make([]byte, 0, 32*len(hashes))
	for i := range hashes {
		b = append(b, hashes[i][:]...)
	}
	return &statepb.Envelope{Body: &statepb.Envelope_BlobHashes{BlobHashes: &statepb.BlobHashes{Hashes: b}}}
}

// sendHashes sends hashes in pages of at most hashPage.
func sendHashes(x *conv, hashes [][32]byte, before func()) error {
	for len(hashes) > 0 {
		k := min(len(hashes), hashPage)
		if before != nil {
			before()
		}
		if err := x.send(hashesMessage(hashes[:k])); err != nil {
			return err
		}
		hashes = hashes[k:]
	}
	return nil
}

// takeHashes adds the hashes of page to list, which holds got of them,
// and returns how many it holds now; a page that is not 1 to hashPage
// whole hashes, or brings more than the list holds, breaks the protocol.
func takeHashes(list [][32]byte, got int, page []byte) (int, bool) {
	k := len(page) / 32
	if len(page) == 0 || len(page)%32 != 0 || k > hashPage || k > len(list)-got {
		return got, false
	}
	for i := range k {
		list[got+i] = [32]byte(page[32*i:])
	}
	return got + k, true
}

// blobTimer tracks a blob attempt's two deadlines: BlobTimeout over the
// whole, and BlobIdle from the last chunk completed.
type blobTimer struct {
	end, idle time.Time
	every     time.Duration
}

func (s *State) newBlobTimer() *blobTimer {
	now := time.Now()
	return &blobTimer{end: now.Add(s.blobTimeout), idle: now.Add(s.blobIdle), every: s.blobIdle}
}

// next is the deadline of the next step.
func (t *blobTimer) next() time.Time {
	if t.idle.Before(t.end) {
		return t.idle
	}
	return t.end
}

// done marks a chunk completed, unless a deadline passed first: work that
// outlasted BlobIdle, or the attempt, ends it rather than renewing it.
func (t *blobTimer) done() error {
	now := time.Now()
	if now.After(t.next()) {
		return errBlobTimeout
	}
	t.idle = now.Add(t.every)
	return nil
}

// bound is ctx ending at the earlier of the two deadlines now, for a
// callback of the application's (OpenBlob, WriteChunk, Commit).
func (t *blobTimer) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithDeadline(ctx, t.next())
}

var errBlobTimeout = &failure{code: "timeout", msg: "the blob took too long"}

func (s *State) serveReadBlob(ctx context.Context, conn *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.ReadBlob) error {
	name, from, c := req.GetName(), req.GetFrom(), req.GetChunkSize()
	digest := req.GetDigest()
	if !validName(name, s.limits.MaxName) || len(req.GetVariant()) > MaxVariant || !validChunkSize(c) ||
		len(digest) != 0 && len(digest) != 32 || from > 0 && len(digest) == 0 {
		return errInvalid
	}
	reg, found := longest(s.reg.blobs, name)
	if !found {
		if role == Guests {
			return errForbidden
		}
		return notFound("no blob " + name)
	}
	if reg.access&role == 0 {
		return errForbidden
	}
	// The head, each hash page and each chunk go only once checked at the
	// current revisions.
	ctx, err := s.guardRequest(ctx, conn, x, peer, KindReadBlob, name, reg.access)
	if err != nil {
		return err
	}
	x.st.SetWriteCompression(reg.compress)
	if c != uint64(s.limits.ChunkSize) {
		return &failure{code: "chunk_size", msg: fmt.Sprintf("this Node's blob chunks are %d bytes", s.limits.ChunkSize)}
	}
	select {
	case s.reading <- struct{}{}:
		defer func() { <-s.reading }()
	default:
		return errBusy
	}
	t := s.newBlobTimer()
	ctx, cancel := context.WithDeadline(ctx, t.end)
	defer cancel()
	octx, ocancel := t.bound(ctx)
	r, ok, err := reg.src.OpenBlob(octx, peer, name, req.GetVariant())
	ocancel()
	if err != nil {
		if errors.Is(octx.Err(), context.DeadlineExceeded) {
			return errBlobTimeout
		}
		if f := rejection(err); f != nil {
			return f
		}
		return failInternal(err)
	}
	if !ok {
		return notFound("no blob " + name)
	}
	defer func() { _ = r.Close() }()
	size := r.Size()
	if size > s.limits.MaxBlob {
		return &failure{code: "too_large", msg: "the blob is larger than the Node sends"}
	}
	hashes, sum := r.Hashes(), r.Digest()
	if uint64(len(hashes)) != chunks(size, s.limits.ChunkSize) || BlobDigest(hashes) != sum {
		return failInternal(errors.New("keywire: a blob source's hash list is not its digest's"))
	}
	if len(digest) == 32 && !bytes.Equal(digest, sum[:]) {
		return &failure{code: "changed", msg: "the blob is no longer the one resumed"}
	}
	// from is a chunk boundary: a multiple of the chunk size, or the size.
	if from > size || from%c != 0 && from != size {
		return errInvalid
	}
	// A write that a peer not reading holds up past a deadline cannot be
	// followed by a Failure: the stream is reset instead. A refusal at the
	// guard, before a write, is told; any other failed write ends the read.
	timedOut := func(err error) error {
		var refused *failure
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return &failure{code: "timeout", msg: "the blob took too long", reset: true}
		case errors.As(err, &refused):
			return refused
		}
		return nil
	}
	_ = x.st.SetWriteDeadline(t.next())
	if err := x.send(&statepb.Envelope{Body: &statepb.Envelope_BlobHead{BlobHead: &statepb.BlobHead{Size: size, Digest: sum[:]}}}); err != nil {
		return timedOut(err)
	}
	if err := sendHashes(x, hashes, func() { _ = x.st.SetWriteDeadline(t.next()) }); err != nil {
		return timedOut(err)
	}
	if err := t.done(); err != nil {
		return err
	}
	chunk := uint64(s.limits.ChunkSize)
	buf := make([]byte, min(uint64(s.limits.PageBytes), chunk, max(size-from, 1)))
	h := sha256.New()
	for i := chunks(from, int(chunk)); i < uint64(len(hashes)); i++ {
		h.Reset()
		start := i * chunk
		end := min(start+chunk, size)
		for off := start; off < end; {
			p := buf[:min(uint64(len(buf)), end-off)]
			if err := readFull(r, p, off); err != nil {
				return failInternal(err)
			}
			h.Write(p)
			_ = x.st.SetWriteDeadline(t.next())
			if err := x.send(&statepb.Envelope{Body: &statepb.Envelope_Blob{Blob: &statepb.Blob{Data: p}}}); err != nil {
				return timedOut(err)
			}
			off += uint64(len(p))
		}
		if [32]byte(h.Sum(nil)) != hashes[i] {
			return failInternal(fmt.Errorf("keywire: chunk %d of blob %s is not its hash", i, name))
		}
		// ReadAt takes no context: a source slower than BlobIdle is
		// caught here, once its chunk is read.
		if err := t.done(); err != nil {
			return err
		}
	}
	_ = x.st.SetWriteDeadline(time.Time{})
	return nil
}

func (s *State) serveWriteBlob(ctx context.Context, conn *keywire.Conn, x *conv, peer keywire.Peer, role Access, req *statepb.WriteBlob) error {
	prefix, size, c := req.GetPrefix(), req.GetSize(), req.GetChunkSize()
	if prefix != "" && !validName(prefix, s.limits.MaxName) || !validChunkSize(c) || len(req.GetDigest()) != 32 {
		return errInvalid
	}
	digest := [32]byte(req.GetDigest())
	reg, ok := s.reg.sinks[prefix]
	if !ok {
		if role == Guests {
			return errForbidden
		}
		return notFound("no blobs are written under " + prefix)
	}
	if reg.access&role == 0 {
		return errForbidden
	}
	// Its answers go only once checked at the current revisions, and a
	// refusal ends the upload, which then commits nothing.
	ctx, err := s.guardRequest(ctx, conn, x, peer, KindWriteBlob, prefix, reg.access)
	if err != nil {
		return err
	}
	// The State's own bound holds whatever the sink says, and is checked
	// before the sink is asked or anything is allocated.
	if size > s.limits.MaxBlob {
		return &failure{code: "too_large", msg: "the blob is larger than the Node takes"}
	}
	if c != uint64(s.limits.ChunkSize) {
		return &failure{code: "chunk_size", msg: fmt.Sprintf("this Node's blob chunks are %d bytes", s.limits.ChunkSize)}
	}
	select {
	case s.writing <- struct{}{}:
		defer func() { <-s.writing }()
	default:
		return errBusy
	}
	t := s.newBlobTimer()
	ctx, cancel := context.WithDeadline(ctx, t.end)
	defer cancel()
	bctx, bcancel := t.bound(ctx)
	up, err := reg.sink.BeginBlob(bctx, peer, prefix, size, digest)
	bcancel()
	if err != nil {
		if errors.Is(bctx.Err(), context.DeadlineExceeded) {
			return errBlobTimeout
		}
		if f := rejection(err); f != nil {
			return f
		}
		return failInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.opts.RequestTimeout)
			defer cancel()
			up.Abort(actx)
		}
	}()
	chunk := uint64(c)
	n := chunks(size, int(c))
	held := up.Held()
	if held > size || held%chunk != 0 && held != size {
		return failInternal(fmt.Errorf("keywire: a blob sink holds %d bytes of %d, not at a chunk boundary", held, size))
	}
	hashes := newHashes(n)
	if err := x.send(&statepb.Envelope{Body: &statepb.Envelope_BlobReady{BlobReady: &statepb.BlobReady{Held: held}}}); err != nil {
		// A refusal at the guard is told; a failed write ends the upload.
		var refused *failure
		if errors.As(err, &refused) {
			return refused
		}
		return nil
	}
	// recv reads the next message within the attempt's deadlines; nil at
	// the end of the opener's side.
	recv := func() (*statepb.Envelope, error) {
		_ = x.st.SetReadDeadline(t.next())
		env, err := x.recv(false)
		switch {
		case errors.Is(err, io.EOF):
			return nil, nil
		case errors.Is(err, os.ErrDeadlineExceeded):
			return nil, errBlobTimeout
		case err != nil && ctx.Err() != nil:
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, errBlobTimeout
			}
			return nil, ctx.Err()
		case err != nil:
			return nil, errInvalid
		}
		return env, nil
	}
	short := &failure{code: "short", msg: "the blob ended before its last chunk"}
	for got := 0; got < len(hashes); {
		env, err := recv()
		if err != nil {
			return err
		}
		if env == nil {
			return short
		}
		page := env.GetBlobHashes()
		if page == nil {
			return errInvalid
		}
		var ok bool
		if got, ok = takeHashes(hashes, got, page.GetHashes()); !ok {
			return errInvalid
		}
	}
	if BlobDigest(hashes) != digest {
		return &failure{code: "digest", msg: "the hash list is not the blob's digest"}
	}
	if err := t.done(); err != nil {
		return err
	}
	var buf []byte
	// The chunks from the first not held; when Held is the size, none.
	first := chunks(held, int(c))
	if n > first {
		buf = make([]byte, 0, min(chunk, size))
	}
	for i := first; i < n; i++ {
		want := min(chunk, size-i*chunk)
		buf = buf[:0]
		for uint64(len(buf)) < want {
			env, err := recv()
			if err != nil {
				return err
			}
			if env == nil {
				return short
			}
			data := env.GetBlob().GetData()
			if env.GetBlob() == nil || len(data) == 0 || len(data) > s.limits.PageBytes || uint64(len(buf)+len(data)) > want {
				return errInvalid
			}
			buf = append(buf, data...)
		}
		if sha256.Sum256(buf) != hashes[i] {
			return &failure{code: "corrupt", msg: fmt.Sprintf("chunk %d is not its hash", i)}
		}
		// The sink has until the earlier deadline: BlobIdle bounds its work
		// on a chunk as it bounds the chunk's arrival.
		wctx, wcancel := t.bound(ctx)
		err := up.WriteChunk(wctx, i, buf)
		wcancel()
		if err != nil {
			if errors.Is(wctx.Err(), context.DeadlineExceeded) {
				return errBlobTimeout
			}
			return failInternal(err)
		}
		if err := t.done(); err != nil {
			return err
		}
	}
	if env, err := recv(); err != nil {
		return err
	} else if env != nil {
		return errInvalid
	}
	_ = x.st.SetReadDeadline(time.Time{})
	// A peer refused since its last check commits nothing.
	if _, err := x.g.wait(ctx); err != nil {
		return err
	}
	committed = true
	cctx, ccancel := t.bound(ctx)
	defer ccancel()
	name, err := up.Commit(cctx, hashes)
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return errBlobTimeout
		}
		return failInternal(err)
	}
	if err := t.done(); err != nil {
		return err
	}
	return x.send(&statepb.Envelope{Body: &statepb.Envelope_BlobWritten{BlobWritten: &statepb.BlobWritten{Name: name}}})
}

// BlobRead says how to read a blob.
type BlobRead struct {
	// Variant is the form to read, at most MaxVariant bytes; nil for the
	// blob as kept.
	Variant []byte
	// From is where to start: zero for the whole blob; to resume, the
	// BlobInfo an earlier read returned. Its Digest, when set, is sent and
	// checked from 0 too: a Node whose blob is no longer that one answers
	// changed.
	From BlobInfo
	// MaxSize refuses a larger blob before any byte (too_large); zero
	// takes the Client's MaxBlob, more is an error.
	MaxSize uint64
}

// BlobInfo is a blob as a read found it.
type BlobInfo struct {
	Size   uint64
	Digest [32]byte
	// Next is where the bytes the writer took end: Size once read whole,
	// and after an error the chunk boundary to resume from.
	Next uint64
}

// ReadBlob writes blob name to w from o.From, one Write per chunk, each
// verified against the blob's hash list first. On an error the BlobInfo
// tells where to resume: Next is the chunk boundary after the last chunk
// w took and Digest the blob's (o.From, if the error came before the Node
// told them). A Node whose blob changed since o.From answers changed.
func (cl *Client) ReadBlob(ctx context.Context, name string, w io.Writer, o BlobRead) (BlobInfo, error) {
	info := o.From
	most := o.MaxSize
	if most == 0 {
		most = cl.limits.MaxBlob
	}
	if most > cl.limits.MaxBlob {
		return info, fmt.Errorf("keywire: a blob read takes at most %d bytes", cl.limits.MaxBlob)
	}
	if len(o.Variant) > MaxVariant {
		return info, fmt.Errorf("keywire: a blob variant is at most %d bytes", MaxVariant)
	}
	chunk := uint64(cl.limits.ChunkSize)
	from := o.From.Next
	if from%chunk != 0 && from != o.From.Size {
		return info, errors.New("keywire: a blob read resumes at a chunk boundary")
	}
	req := &statepb.ReadBlob{Name: name, Variant: o.Variant, From: from, ChunkSize: chunk}
	// The digest is sent whenever it is known, from 0 too: a read resumed
	// before its first chunk must not take another blob under it.
	known := from > 0 || o.From.Digest != [32]byte{}
	if known {
		req.Digest = o.From.Digest[:]
	}
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_ReadBlob{ReadBlob: req}})
	if err != nil {
		return info, err
	}
	defer x.st.Reset(keywire.CodeCancel)
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	fail := func(err error) (BlobInfo, error) {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return info, err
	}
	env, err := cl.first(x)
	if err != nil {
		return fail(err)
	}
	head := env.GetBlobHead()
	if head == nil || len(head.GetDigest()) != 32 {
		return fail(errUnexpected)
	}
	size, sum := head.GetSize(), [32]byte(head.GetDigest())
	if known && sum != o.From.Digest || from > size || from%chunk != 0 && from != size {
		return fail(errUnexpected)
	}
	if size > most {
		return fail(&Failure{Code: "too_large", Message: "the blob is larger than this read takes"})
	}
	info = BlobInfo{Size: size, Digest: sum, Next: from}
	// recv reads the next message; nil at the end of the stream.
	recv := func() (*statepb.Envelope, error) {
		env, err := x.recv(false)
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if f := env.GetFailure(); f != nil {
			if err := checkAnswer(f.GetCode(), f.GetMessage()); err != nil {
				return nil, err
			}
			return nil, &Failure{Code: f.GetCode(), Message: f.GetMessage()}
		}
		return env, nil
	}
	short := &Failure{Code: "short", Message: "the blob ended before its last chunk"}
	hashes := newHashes(chunks(size, cl.limits.ChunkSize))
	for got := 0; got < len(hashes); {
		env, err := recv()
		if err != nil {
			return fail(err)
		}
		if env == nil {
			return fail(short)
		}
		var ok bool
		if got, ok = takeHashes(hashes, got, env.GetBlobHashes().GetHashes()); !ok {
			return fail(errUnexpected)
		}
	}
	if BlobDigest(hashes) != sum {
		return fail(&Failure{Code: "digest", Message: "the hash list is not the blob's digest"})
	}
	var buf []byte
	if size > from {
		buf = make([]byte, 0, min(chunk, size-from))
	}
	for i := chunks(from, cl.limits.ChunkSize); i < uint64(len(hashes)); i++ {
		want := min(chunk, size-i*chunk)
		buf = buf[:0]
		for uint64(len(buf)) < want {
			env, err := recv()
			if err != nil {
				return fail(err)
			}
			if env == nil {
				return fail(short)
			}
			data := env.GetBlob().GetData()
			if env.GetBlob() == nil || len(data) == 0 || uint64(len(buf)+len(data)) > want {
				return fail(errUnexpected)
			}
			buf = append(buf, data...)
		}
		if sha256.Sum256(buf) != hashes[i] {
			return fail(&Failure{Code: "corrupt", Message: fmt.Sprintf("chunk %d is not its hash", i)})
		}
		if k, err := w.Write(buf); err != nil || k != len(buf) {
			if err == nil {
				err = io.ErrShortWrite
			}
			return info, err
		}
		info.Next += want
	}
	if env, err := recv(); err != nil {
		return fail(err)
	} else if env != nil {
		return fail(errUnexpected)
	}
	return info, nil
}

// WriteBlob writes size bytes of r as a blob under prefix and returns the
// name the Node gave it. It reads r once to hash it, then sends the
// chunks the Node's sink does not already hold: called again with the
// same bytes after a cut, it resumes. A chunk of r that changed since it
// was hashed fails changed before it is sent.
func (cl *Client) WriteBlob(ctx context.Context, prefix string, r io.ReaderAt, size uint64) (string, error) {
	if size > cl.limits.MaxBlob {
		return "", &Failure{Code: "too_large", Message: "the blob is larger than this client's MaxBlob"}
	}
	digest, hashes, err := HashBlob(ctx, r, size, cl.limits.ChunkSize)
	if err != nil {
		return "", err
	}
	chunk := uint64(cl.limits.ChunkSize)
	x, err := cl.open(ctx, &statepb.Envelope{Body: &statepb.Envelope_WriteBlob{WriteBlob: &statepb.WriteBlob{
		Prefix: prefix, Size: size, ChunkSize: chunk, Digest: digest[:]}}})
	if err != nil {
		return "", err
	}
	defer x.st.Reset(keywire.CodeCancel)
	defer context.AfterFunc(ctx, func() { x.st.Reset(keywire.CodeCancel) })()
	fail := func(err error) (string, error) {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return "", err
	}
	env, err := cl.first(x)
	if err != nil {
		return fail(err)
	}
	ready := env.GetBlobReady()
	if ready == nil {
		return fail(errUnexpected)
	}
	held := ready.GetHeld()
	if held > size || held%chunk != 0 && held != size {
		return fail(errUnexpected)
	}
	// answer is what the Node said when a send failed: it may have
	// refused the blob, with its reason, and closed.
	answer := func(err error) (string, error) {
		if env, rerr := x.recv(false); rerr == nil {
			if f := env.GetFailure(); f != nil && checkAnswer(f.GetCode(), f.GetMessage()) == nil {
				return "", &Failure{Code: f.GetCode(), Message: f.GetMessage()}
			}
		}
		return fail(err)
	}
	if err := sendHashes(x, hashes, nil); err != nil {
		return answer(err)
	}
	var buf []byte
	if size > held {
		buf = make([]byte, min(chunk, size-held))
	}
	page := uint64(cl.limits.PageBytes)
	for i := chunks(held, cl.limits.ChunkSize); i < uint64(len(hashes)); i++ {
		p := buf[:min(chunk, size-i*chunk)]
		if err := readFull(r, p, i*chunk); err != nil {
			return fail(err)
		}
		if sha256.Sum256(p) != hashes[i] {
			return fail(&Failure{Code: "changed", Message: fmt.Sprintf("chunk %d changed since it was hashed", i)})
		}
		for len(p) > 0 {
			k := min(uint64(len(p)), page)
			if err := x.send(&statepb.Envelope{Body: &statepb.Envelope_Blob{Blob: &statepb.Blob{Data: p[:k]}}}); err != nil {
				return answer(err)
			}
			p = p[k:]
		}
	}
	if err := x.st.CloseWrite(); err != nil {
		return answer(err)
	}
	env, err = x.recv(false)
	if err != nil {
		return fail(err)
	}
	if f := env.GetFailure(); f != nil {
		if err := checkAnswer(f.GetCode(), f.GetMessage()); err != nil {
			return "", err
		}
		return "", &Failure{Code: f.GetCode(), Message: f.GetMessage()}
	}
	w := env.GetBlobWritten()
	if w == nil {
		return fail(errUnexpected)
	}
	return w.GetName(), nil
}

package keywire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/internal/compress"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// compressConns connects two devices over a socket on this host, either
// or both stating no features, each compressing as CompressForce does.
func compressConns(t *testing.T, clientOff, serverOff bool, mod ...func(*Limits)) (*Conn, *Conn) {
	t.Helper()
	server := newDevice(t, testNetwork, mod...)
	client := newDevice(t, testNetwork, mod...)
	server.net.cfg.DisableCompression = serverOff
	client.net.cfg.DisableCompression = clientOff
	// Both on this host, over one socket: loopback, which CompressAuto
	// would not compress.
	server.net.cfg.Compression, client.net.cfg.Compression = CompressForce, CompressForce
	admitKey(t, server.net.cfg.Roster, client.kp.Public)
	c, err := client.net.dial(testCtx(t), server.url, server.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	return c, accepted
}

// synthetic is repetitive JSON-like data, as a log of streamed messages.
func synthetic(n int) []byte {
	var b []byte
	for i := 0; len(b) < n; i++ {
		b = fmt.Appendf(b, `{"type":"delta","seq":%d,"role":"assistant","text":"part %d of a synthetic reply"}`+"\n", i, i%13)
	}
	return b[:n]
}

// exchange writes data both ways on a stream opened with opts and checks
// it arrives; it returns the two ends.
func exchange(t *testing.T, c, accepted *Conn, data []byte, opts ...StreamOption) (*Stream, *Stream) {
	t.Helper()
	st, err := c.OpenStream(testCtx(t), opts...)
	if err != nil {
		t.Fatal(err)
	}
	// Writes in pieces of every size, the last larger than a block.
	go func() {
		for rest, i := data, 1; len(rest) > 0; i *= 3 {
			n := min(len(rest), i)
			if _, err := st.Write(rest[:n]); err != nil {
				t.Error(err)
				return
			}
			rest = rest[n:]
		}
		_ = st.CloseWrite()
	}()
	peer, err := accepted.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(peer)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d bytes of %d: %v", len(got), len(data), err)
	}
	if _, err := peer.Write(data); err != nil {
		t.Fatal(err)
	}
	_ = peer.CloseWrite()
	back, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(back, data) {
		t.Fatalf("back %d bytes of %d: %v", len(back), len(data), err)
	}
	return st, peer
}

func TestCompressedStream(t *testing.T) {
	c, accepted := compressConns(t, false, false)
	if !c.Compression() || !accepted.Compression() {
		t.Fatal("no compression between two devices stating it")
	}
	st, peer := exchange(t, c, accepted, synthetic(300_000), WithCompression())
	if !st.Compressed() || !peer.Compressed() {
		t.Fatal("stream not compressed")
	}
	st, peer = exchange(t, c, accepted, synthetic(1000))
	if st.Compressed() || peer.Compressed() {
		t.Fatal("stream compressed unasked")
	}
	// Encoders are given back as the streams end.
	deadline := time.Now().Add(5 * time.Second)
	for c.compression.Used() != 0 || accepted.compression.Used() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("compression memory held: %d, %d", c.compression.Used(), accepted.compression.Used())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestCompressionMixed: a side stating no features, as an implementation
// without compression, leaves every stream uncompressed, both ways.
func TestCompressionMixed(t *testing.T) {
	for _, c := range []struct {
		name              string
		clientOff, srvOff bool
	}{{"dialer without", true, false}, {"responder without", false, true}, {"both without", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			conn, accepted := compressConns(t, c.clientOff, c.srvOff)
			if conn.Compression() || accepted.Compression() {
				t.Fatal("compression without both sides")
			}
			st, peer := exchange(t, conn, accepted, synthetic(100_000), WithCompression())
			if st.Compressed() || peer.Compressed() {
				t.Fatal("stream compressed")
			}
			// And the other way.
			st, peer = exchange(t, accepted, conn, synthetic(1000), WithCompression())
			if st.Compressed() || peer.Compressed() {
				t.Fatal("stream compressed")
			}
		})
	}
}

// TestCompressionHandshake: a dialer stating no features refuses a
// message 2 that states some; one stating them takes a HandshakeReply,
// strictly decoded.
func TestCompressionHandshake(t *testing.T) {
	if _, _, _, err := readIKReply([]byte{0x08, 0x01}, 0, nil); err == nil {
		t.Fatal("a dialer stating no features took a reply stating some")
	}
	if f, _, _, err := readIKReply([]byte{0x08, 0x03}, 1, nil); err != nil || f != 3 {
		t.Fatal(f, err)
	}
	for _, bad := range [][]byte{{0x08, 0x00}, {0x08}, {0x20, 0x01}} {
		if _, _, _, err := readIKReply(bad, 1, nil); err == nil && !bytes.Equal(bad, []byte{0x20, 0x01}) {
			t.Fatalf("reply %x taken", bad)
		}
	}
	// An unknown field is skipped: features 0 then.
	if f, _, _, err := readIKReply([]byte{0x20, 0x01}, 1, nil); err != nil || f != 0 {
		t.Fatal(f, err)
	}
}

// view is a loopback view of local and remote.
func view(local, remote string) []byte {
	b := make([]byte, 0, loopbackViewSize)
	for _, s := range []string{local, remote} {
		a := netip.MustParseAddrPort(s)
		ip := a.Addr().Unmap().As16()
		b = binary.BigEndian.AppendUint16(append(b, ip[:]...), a.Port())
	}
	return b
}

// TestLoopbackViews: views of one socket from its two ends make a
// connection end-to-end loopback; a second socket in between (a relay,
// forwarder or proxy here) does not. Views are decoded strictly, and a
// reply's view only answers one.
func TestLoopbackViews(t *testing.T) {
	dialer := view("127.0.0.1:50000", "127.0.0.1:8080")
	if !endToEndLoopback(dialer, view("127.0.0.1:8080", "127.0.0.1:50000")) {
		t.Fatal("one socket, two ends: not loopback")
	}
	if !endToEndLoopback(view("[::1]:50000", "[::1]:8080"), view("[::1]:8080", "[::1]:50000")) {
		t.Fatal("IPv6: not loopback")
	}
	// A proxy on this host: its own socket to the responder.
	if endToEndLoopback(dialer, view("127.0.0.1:8080", "127.0.0.1:50001")) {
		t.Fatal("a second socket taken for the first")
	}
	if endToEndLoopback(dialer, nil) || endToEndLoopback(nil, dialer) {
		t.Fatal("one view taken for two")
	}
	for _, bad := range [][]byte{dialer[:35], append(dialer, 0), view("10.0.0.1:1", "127.0.0.1:2"), view("127.0.0.1:1", "[::2]:2")} {
		if checkLoopbackView(bad) == nil {
			t.Fatalf("view %x taken", bad)
		}
	}
	proof := bytes.Repeat([]byte{7}, 32)
	reply, err := ikReply(1, dialer, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, v, pr, err := readIKReply(reply, 1, dialer); err != nil || !bytes.Equal(v, dialer) || !bytes.Equal(pr, proof) {
		t.Fatal(v, err)
	}
	if _, _, _, err := readIKReply(reply, 1, nil); err == nil {
		t.Fatal("a view taken that was not asked for")
	}
	// A proof is 32 bytes, and goes only with a view.
	for _, bad := range [][]byte{proof[:31], append(proof, 0)} {
		r, _ := ikReply(1, dialer, bad)
		if _, _, _, err := readIKReply(r, 1, dialer); err == nil {
			t.Fatalf("proof of %d bytes taken", len(bad))
		}
	}
	if r, _ := ikReply(1, nil, proof); func() bool { _, _, _, err := readIKReply(r, 1, dialer); return err == nil }() {
		t.Fatal("a proof without a view taken")
	}
	// A view goes only with features.
	if p, _ := ikPayload(nil, 0, dialer, proof); len(p) != 0 {
		t.Fatalf("payload %x without features", p)
	}
	if p, _ := ikReply(0, dialer, proof); len(p) != 0 {
		t.Fatalf("reply %x without features", p)
	}
	// Only with stream encodings, which alone loopback serves: features
	// without them are still stated, with no view.
	other := featureAlternates | featureGenesisRetire
	var claim wirepb.Credentials
	if p, _ := ikPayload(nil, other, dialer, proof); proto.Unmarshal(p, &claim) != nil || claim.Features != other || claim.Loopback != nil || claim.LoopbackProof != nil {
		t.Fatalf("payload %v without stream encodings", &claim)
	}
	r, _ := ikReply(other, dialer, proof)
	if f, v, _, err := readIKReply(r, other, dialer); err != nil || f != other || v != nil {
		t.Fatal("a reply without stream encodings", err)
	}
	// A responder of an earlier version sends its view with any features
	// it states, stream encodings or not: taken.
	earlier, _ := proto.Marshal(&wirepb.HandshakeReply{Features: featureAlternates, Loopback: dialer, LoopbackProof: proof})
	if f, v, _, err := readIKReply(earlier, featureEncodings|other, dialer); err != nil || f != featureAlternates || !bytes.Equal(v, dialer) {
		t.Fatal("an earlier responder's view refused", err)
	}
}

func TestCompressionGuest(t *testing.T) {
	for _, off := range []bool{false, true} {
		f := newGuestFixture(t, time.Now())
		cfg := f.g.cfg
		cfg.DisableCompression = off
		c, server, err := guestConnect(t, f, f.token(t, TokenShare), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if c.Compression() == off || server.Compression() == off {
			t.Fatalf("guest without features %v: compression %v, %v", off, c.Compression(), server.Compression())
		}
		st, peer := exchange(t, c, server, synthetic(70_000), WithCompression())
		if st.Compressed() == off || peer.Compressed() == off {
			t.Fatal("guest stream compression")
		}
	}
}

func TestCompressionPaired(t *testing.T) {
	for _, off := range []bool{false, true} {
		secret := []byte("0123456789abcdef0123456789abcdef")
		node := newInviter(t, secret)
		client := newDevice(t, testNetwork)
		client.net.cfg.DisableCompression = off
		grantTest(t, node.net.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: node.kp.Public, Name: "Inviter"})
		if _, err := client.net.cfg.Roster.Apply(node.net.cfg.Roster.Records()); err != nil {
			t.Fatal(err)
		}
		if _, err := client.net.Pair(testCtx(t), node.url, node.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err != nil {
			t.Fatal(err)
		}
		c := pairedConn(t, client.net, node.kp.Public)
		accepted, err := node.net.acceptConn(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		if c.Compression() == off || accepted.Compression() == off {
			t.Fatalf("paired without features %v: compression %v, %v", off, c.Compression(), accepted.Compression())
		}
		exchange(t, c, accepted, synthetic(5000), WithCompression())
	}
}

// rawBlocks reads n bytes of peer's blocks as they came.
func rawBlocks(t *testing.T, peer *Stream, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(peer.st, b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestCompressionToggle: with write compression off, data goes as a plain
// block, out of the context.
func TestCompressionToggle(t *testing.T) {
	c, accepted := compressConns(t, false, false)
	st, err := c.OpenStream(testCtx(t), WithCompression())
	if err != nil {
		t.Fatal(err)
	}
	st.SetWriteCompression(false)
	secret := []byte("a secret, sent as it is")
	if _, err := st.Write(secret); err != nil {
		t.Fatal(err)
	}
	peer, err := accepted.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := rawBlocks(t, peer, 1+len(secret)); got[0] != byte(len(secret)*2+1) || !bytes.Equal(got[1:], secret) {
		t.Fatalf("not a plain block: %x", got)
	}
	st.SetWriteCompression(true)
	msg := bytes.Repeat([]byte("compressed "), 50)
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	head := rawBlocks(t, peer, 2)
	if head[0]&1 != 0 {
		t.Fatalf("not a deflate block: %x", head)
	}
}

// TestCompressionBudget: with room for one encoder, streams writing in
// turn (each block encoded before the next stream writes: an encoder
// busy encoding is not taken) hand it on and every block is still
// deflated; with no room for one, blocks go plain.
func TestCompressionBudget(t *testing.T) {
	c, accepted := compressConns(t, false, false, func(l *Limits) {
		l.CompressionMemory = compress.EncoderBytes + 2*compress.WindowBytes
	})
	msg := bytes.Repeat([]byte("abcdefgh"), 64)
	var peers []*Stream
	var streams []*Stream
	for range 3 {
		st, err := c.OpenStream(testCtx(t), WithCompression())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = st.Write(msg)
		_ = st.wr.Flush()
		p, err := accepted.acceptStream(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		streams, peers = append(streams, st), append(peers, p)
	}
	for round := range 3 {
		for i, st := range streams {
			if round > 0 {
				_, _ = st.Write(msg)
				_ = st.wr.Flush()
			}
			if b := rawBlocks(t, peers[i], 1); b[0]&1 != 0 {
				t.Fatalf("stream %d, round %d: block not deflated", i, round)
			}
			// The rest of the block.
			rest := rawBlocks(t, peers[i], 2)
			rawBlocks(t, peers[i], int(rest[1]))
		}
	}
	if u := c.compression.Used(); u > compress.EncoderBytes+2*compress.WindowBytes {
		t.Fatalf("%d bytes held", u)
	}
	small, smallPeer := compressConns(t, false, false, func(l *Limits) { l.CompressionMemory = 1 })
	st, err := small.OpenStream(testCtx(t), WithCompression())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write(msg)
	p, err := smallPeer.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if b := rawBlocks(t, p, 1); b[0]&1 != 1 {
		t.Fatal("deflated with no room for an encoder")
	}
}

// TestCompressionMalformed: a block that does not decode fails the read
// and resets the stream with code 0, leaving the connection.
func TestCompressionMalformed(t *testing.T) {
	c, accepted := compressConns(t, false, false)
	st, err := c.OpenStream(testCtx(t), WithCompression())
	if err != nil {
		t.Fatal(err)
	}
	// Size 1, deflate, length 1: a body with BFINAL set.
	if _, err := st.st.Write([]byte{0x02, 0x01, 0x03}); err != nil {
		t.Fatal(err)
	}
	peer, err := accepted.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 10)); !errors.Is(err, ErrCompression) {
		t.Fatal(err)
	}
	var reset *ResetError
	if _, err := st.Read(make([]byte, 1)); !errors.As(err, &reset) || reset.Code != CodeCancel || !reset.Remote {
		t.Fatal(err)
	}
	exchange(t, c, accepted, synthetic(100), WithCompression())
}

// TestCompressionReadDeadline: a read deadline in the middle of a block
// leaves the stream readable.
func TestCompressionReadDeadline(t *testing.T) {
	c, accepted := compressConns(t, false, false)
	st, err := c.OpenStream(testCtx(t), WithCompression())
	if err != nil {
		t.Fatal(err)
	}
	var e = compress.NewEncoder()
	block, _ := e.AppendDeflate(nil, synthetic(5000))
	_, _ = st.st.Write(block[:len(block)/2])
	peer, err := accepted.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := peer.Read(make([]byte, 10)); err == nil {
		t.Fatal("read half a block")
	}
	_ = peer.SetReadDeadline(time.Time{})
	_, _ = st.st.Write(block[len(block)/2:])
	got := make([]byte, 5000)
	if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, synthetic(5000)) {
		t.Fatal(err)
	}
}

// TestCompressionCloseMidBlock: a read that stopped inside a block, then
// Close or Reset, leaves later and concurrent reads with the stream's own
// error.
func TestCompressionCloseMidBlock(t *testing.T) {
	for _, how := range []string{"close", "reset", "close concurrent", "reset concurrent"} {
		t.Run(how, func(t *testing.T) {
			c, accepted := compressConns(t, false, false)
			st, err := c.OpenStream(testCtx(t), WithCompression())
			if err != nil {
				t.Fatal(err)
			}
			block, _ := compress.NewEncoder().AppendDeflate(nil, synthetic(5000))
			if _, err := st.st.Write(block[:len(block)/2]); err != nil {
				t.Fatal(err)
			}
			peer, err := accepted.acceptStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			concurrent := strings.HasSuffix(how, "concurrent")
			done := make(chan error, 1)
			if concurrent {
				go func() {
					_, err := peer.Read(make([]byte, 10))
					done <- err
				}()
				time.Sleep(50 * time.Millisecond)
			} else {
				_ = peer.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				if _, err := peer.Read(make([]byte, 10)); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
				_ = peer.SetReadDeadline(time.Time{})
			}
			reset := strings.HasPrefix(how, "reset")
			if reset {
				peer.Reset(CodeCancel)
			} else {
				_ = peer.Close()
			}
			if concurrent {
				if err := <-done; err == nil {
					t.Fatal("waiting read returned no error")
				}
			}
			for range 2 {
				_, err := peer.Read(make([]byte, 10))
				var re *ResetError
				if reset && !errors.As(err, &re) || !reset && !errors.Is(err, ErrStreamClosed) {
					t.Fatalf("read after %s: %v", how, err)
				}
			}
		})
	}
}

// modeConns connects a client to a server over a socket on this host,
// each with its compression mode, sharing a loopback secret, through a
// TCP proxy on this host if proxied, and returns both ends.
func modeConns(t *testing.T, client, server CompressionMode, proxied bool) (*Conn, *Conn) {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "loopback-secret")
	return secretConns(t, client, server, proxied, secret, secret)
}

// secretConns is modeConns, each device with the loopback secret file
// given.
func secretConns(t *testing.T, client, server CompressionMode, proxied bool, clientSecret, serverSecret string) (*Conn, *Conn) {
	t.Helper()
	s, c := newDevice(t, testNetwork), newDevice(t, testNetwork)
	s.net.cfg.Compression, c.net.cfg.Compression = server, client
	s.net.cfg.hostSecret = &hostSecret{path: serverSecret}
	c.net.cfg.hostSecret = &hostSecret{path: clientSecret}
	admitKey(t, s.net.cfg.Roster, c.kp.Public)
	url := s.url
	if proxied {
		url = "ws://" + tcpProxy(t, strings.TrimPrefix(s.url, "ws://"))
	}
	dialed, err := c.net.dial(testCtx(t), url, s.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := s.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	return dialed, accepted
}

// tcpProxy forwards connections to a port of its own on this host to
// target, a socket of its own to target for each, and returns its address.
func tcpProxy(t *testing.T, target string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	return ln.Addr().String()
}

// TestCompressionLoopback: two devices on this host over one socket are
// end-to-end loopback, and under CompressAuto open their streams
// uncompressed; CompressForce compresses them; through a proxy on this
// host, a second socket, the connection is not loopback and compresses.
func TestCompressionLoopback(t *testing.T) {
	dialed, accepted := modeConns(t, CompressAuto, CompressAuto, false)
	if !dialed.Loopback() || !accepted.Loopback() {
		t.Fatal("one socket on this host: not loopback")
	}
	for _, c := range []*Conn{dialed, accepted} {
		st, err := c.OpenStream(testCtx(t), WithCompression())
		if err != nil {
			t.Fatal(err)
		}
		if st.Compressed() {
			t.Fatal("compressed on loopback under CompressAuto")
		}
	}
	dialed, _ = modeConns(t, CompressForce, CompressAuto, false)
	if st, err := dialed.OpenStream(testCtx(t), WithCompression()); err != nil || !st.Compressed() {
		t.Fatal("not compressed under CompressForce", err)
	}
	dialed, accepted = modeConns(t, CompressAuto, CompressAuto, true)
	if dialed.Loopback() || accepted.Loopback() {
		t.Fatal("a connection through a proxy taken for loopback")
	}
	// Mirrored views, but other secrets: as two hosts (or users, or
	// namespaces) whose sockets a tunnel joins.
	dir := t.TempDir()
	dialed, accepted = secretConns(t, CompressAuto, CompressAuto, false, filepath.Join(dir, "a"), filepath.Join(dir, "b"))
	if dialed.Loopback() || accepted.Loopback() {
		t.Fatal("ends of other secrets taken for loopback")
	}
	if st, err := dialed.OpenStream(testCtx(t), WithCompression()); err != nil || !st.Compressed() {
		t.Fatal("not compressed between other secrets", err)
	}
	// One secret, as a home on a network file system shares it, but two
	// hosts' names: not loopback.
	shared := filepath.Join(dir, "shared")
	s, c := newDevice(t, testNetwork), newDevice(t, testNetwork)
	s.net.cfg.hostSecret = &hostSecret{path: shared, host: "host-a"}
	c.net.cfg.hostSecret = &hostSecret{path: shared, host: "host-b"}
	admitKey(t, s.net.cfg.Roster, c.kp.Public)
	far, err := c.net.dial(testCtx(t), s.url, s.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	near, err := s.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if far.Loopback() || near.Loopback() {
		t.Fatal("two hosts' names taken for one host")
	}
	// A secret neither side can read or make: no claim.
	bad := filepath.Join(dir, "a", "inside-a-file")
	dialed, accepted = secretConns(t, CompressAuto, CompressAuto, false, bad, bad)
	if dialed.Loopback() || accepted.Loopback() {
		t.Fatal("loopback without a secret")
	}
	if st, err := dialed.OpenStream(testCtx(t), WithCompression()); err != nil || !st.Compressed() {
		t.Fatal("not compressed through a proxy", err)
	}
}

// TestCompressionOff: under CompressOff a device opens its streams
// uncompressed, and writes plain on the compressed streams its peer
// opens, whatever SetWriteCompression asks.
func TestCompressionOff(t *testing.T) {
	dialed, accepted := modeConns(t, CompressOff, CompressForce, false)
	st, err := dialed.OpenStream(testCtx(t), WithCompression())
	if err != nil || st.Compressed() {
		t.Fatal("compressed under CompressOff", err)
	}
	// The peer, forcing, opens a compressed stream: this side's writes on
	// it go plain.
	theirs, err := accepted.OpenStream(testCtx(t), WithCompression())
	if err != nil || !theirs.Compressed() {
		t.Fatal("not compressed under CompressForce", err)
	}
	if _, err := theirs.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	mine, err := dialed.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(mine, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	mine.SetWriteCompression(true)
	msg := bytes.Repeat([]byte("compressible "), 50)
	if _, err := mine.Write(msg); err != nil {
		t.Fatal(err)
	}
	if head := rawBlocks(t, theirs, 2); head[0]&1 != 1 {
		t.Fatalf("not a plain block: %x", head)
	}
}

// TestCompressionReceiveMemory: a receiver whose bound has no room to
// decode a block refuses the stream: reset with code 1, its reads failing
// with ErrCompressionMemory; the connection carries on.
func TestCompressionReceiveMemory(t *testing.T) {
	server := newDevice(t, testNetwork)
	client := newDevice(t, testNetwork, func(l *Limits) { l.CompressionMemory = 100_000 })
	server.net.cfg.Compression, client.net.cfg.Compression = CompressForce, CompressForce
	admitKey(t, server.net.cfg.Roster, client.kp.Public)
	c, err := client.net.dial(testCtx(t), server.url, server.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.net.acceptConn(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.OpenStream(testCtx(t), WithCompression())
	if err != nil || !st.Compressed() {
		t.Fatal("not compressed", err)
	}
	if _, err := st.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	peer, err := accepted.acceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(synthetic(10_000)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(st); !errors.Is(err, ErrCompressionMemory) {
		t.Fatal(err)
	}
	var reset *ResetError
	if _, err := io.ReadAll(peer); !errors.As(err, &reset) || reset.Code != 1 {
		t.Fatal("peer not told", err)
	}
	// The connection carries on: an uncompressed stream works.
	plain, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Write([]byte("still here")); err != nil {
		t.Fatal(err)
	}
}

// TestCompressionDecodeReleased: a stream's decoding state stops counting
// however it ends: reset by the peer, reset or closed here, or closed by
// the peer once all it sent was read, even never read to its end. More
// streams than the bound holds contexts for, one after another.
func TestCompressionDecodeReleased(t *testing.T) {
	c, accepted := compressConns(t, false, false)
	msg := synthetic(4000)
	for i := range 200 {
		st, err := accepted.OpenStream(testCtx(t), WithCompression())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write(msg); err != nil {
			t.Fatal(err)
		}
		mine, err := c.acceptStream(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(mine, make([]byte, len(msg))); err != nil {
			t.Fatal(err)
		}
		switch i % 4 {
		case 0:
			st.Reset(1)
			// A read waiting as the stream ends fails with its error.
			var reset *ResetError
			if _, err := mine.Read(make([]byte, 1)); !errors.As(err, &reset) {
				t.Fatal(err)
			}
		case 1:
			mine.Reset(1)
		case 2:
			_ = mine.Close()
			st.Reset(1)
		case 3:
			// The peer closes; this side never reads to the end.
			_ = st.CloseWrite()
			_ = mine.CloseWrite()
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.compression.Used() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if u := c.compression.Used(); u != 0 {
		t.Fatalf("%d bytes still counted", u)
	}
}

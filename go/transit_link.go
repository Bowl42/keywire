package keywire

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/Bowl42/keywire/go/internal/noise"
)

const (
	transitCaller byte = iota + 1
	transitNeighbor
	transitProof
)

// Coalesce the nested header and ciphertext into one outer credit.
type nestedPath struct{ *framedStream }

func (p nestedPath) ReadInto(ctx context.Context, buf []byte) ([]byte, error) {
	return p.readLimited(ctx, func() []byte { return buf }, transitChunk-4)
}

func (p nestedPath) ReadPooled(ctx context.Context, get func() []byte) ([]byte, error) {
	return p.readLimited(ctx, get, transitChunk-4)
}

func (p nestedPath) Write(ctx context.Context, b []byte) error {
	if len(b) > transitChunk-4 {
		return ErrRefused
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	msg := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(msg, uint32(len(b)))
	copy(msg[4:], b)
	_, err := p.stream.Write(msg)
	return err
}

const transitChunk = 16 << 10

// A fresh circuit ticket is identical on all three authenticated links.
// The destination class is 0 for an owner and 1 for an anonymous share.
type transitTicket [73]byte

func (t transitTicket) node() NodeID    { return NodeID(t[:16]) }
func (t transitTicket) nonce() [16]byte { return [16]byte(t[16:32]) }
func (t transitTicket) caller() Key     { return Key(t[40:72]) }
func (t transitTicket) valid(now time.Time) bool {
	end := time.UnixMilli(int64(binary.BigEndian.Uint64(t[32:40])))
	return t[72] <= 1 && t.node() != (NodeID{}) && t.caller() != (Key{}) && end.After(now) && end.Sub(now) <= 15*time.Second
}

func ticket(node NodeID, key Key, guest bool) (transitTicket, error) {
	var t transitTicket
	copy(t[:], node[:])
	if _, err := rand.Read(t[16:32]); err != nil {
		return t, err
	}
	binary.BigEndian.PutUint64(t[32:], uint64(time.Now().Add(transitSetup).UnixMilli()))
	copy(t[40:], key[:])
	if guest {
		t[72] = 1
	}
	return t, nil
}

// Transit has a separate Noise domain. A first flight alone is replayable.
// Only authenticated transport data after the reply proves liveness.
func linkHandshake(ctx context.Context, path msgPath, c Corridor, local Keypair, stage byte, t *transitTicket, dial bool) (*transitLink, error) {
	if stage < transitCaller || stage > transitProof {
		return nil, ErrRefused
	}
	var first []byte
	var err error
	if !dial {
		first, err = path.ReadInto(ctx, nil)
		if err != nil || len(first) <= len(t) {
			return nil, ErrRefused
		}
		var got transitTicket
		copy(got[:], first)
		if !got.valid(time.Now()) || stage == transitProof && got != *t {
			return nil, ErrRefused
		}
		*t = got
	}
	remote := c.Last.Noise
	if stage == transitCaller {
		remote = c.First.Noise
	}
	binding := append(c.binding(), stage)
	h, err := noise.New(noise.Config{Initiator: dial, Pattern: noise.IK, Static: local.noise(), RemoteStatic: remote[:], Prologue: append(binding, t[:]...)})
	if err != nil {
		return nil, err
	}
	if dial {
		msg, err := h.WriteMessage(nil)
		if err != nil {
			return nil, err
		}
		if err = path.Write(ctx, append(t[:], msg...)); err != nil {
			return nil, err
		}
		reply, err := path.ReadInto(ctx, nil)
		if err != nil {
			return nil, err
		}
		if payload, e := h.ReadMessage(reply); e != nil || len(payload) != 0 {
			return nil, ErrRefused
		}
	} else {
		payload, err := h.ReadMessage(first[len(t):])
		want := t.caller()
		if stage == transitNeighbor {
			want = c.First.Noise
		}
		if err != nil || len(payload) != 0 || !bytes.Equal(h.RemoteStatic(), want[:]) {
			return nil, ErrRefused
		}
		reply, err := h.WriteMessage(nil)
		if err != nil {
			return nil, err
		}
		if err = path.Write(ctx, reply); err != nil {
			return nil, err
		}
	}
	send, recv := h.Ciphers()
	chunk := transitChunk
	if stage == transitProof {
		chunk -= 20
	}
	l := &transitLink{chunk: chunk, path: path, hs: h, send: send, recv: recv, done: make(chan struct{}), in: make(chan []byte, 2), owed: make(chan struct{}, 2), credit: make(chan struct{}, 2)}
	go l.receive()
	return l, nil
}

// Two frames of initial credit per direction. Reads return a frame's
// credit only after the consumer has taken the entire frame.
type transitLink struct {
	chunk        int
	path         msgPath
	hs           *noise.Handshake
	send, recv   *noise.Cipher
	mu           sync.Mutex
	once         sync.Once
	in           chan []byte
	owed, credit chan struct{}
	done         chan struct{}
	left         []byte
}

func (l *transitLink) Close() error {
	l.once.Do(func() { close(l.done); _ = l.path.Close() })
	return nil
}

func (l *transitLink) receive() {
	defer func() { _ = l.Close() }()
	for {
		b, err := l.path.ReadInto(context.Background(), nil)
		if err != nil || len(b) > l.chunk+16 {
			return
		}
		m, err := l.recv.Decrypt(nil, nil, b)
		if err != nil {
			return
		}
		if len(m) == 0 {
			select {
			case <-l.credit:
			default:
				return
			}
		} else {
			select {
			case l.owed <- struct{}{}:
			default:
				return
			}
			l.in <- m
		}
	}
}

func (l *transitLink) frame(data []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, err := l.send.Encrypt(nil, nil, data)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return l.path.Write(ctx, b)
}
func (l *transitLink) takeCredit(timeout time.Duration) error {
	select {
	case l.credit <- struct{}{}:
		return nil
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-timer.C:
		_ = l.Close()
		return context.DeadlineExceeded
	case <-l.done:
		return io.ErrClosedPipe
	case l.credit <- struct{}{}:
		return nil
	}
}
func (l *transitLink) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		if err := l.takeCredit(30 * time.Second); err != nil {
			return total, err
		}
		n := min(len(b), l.chunk)
		if err := l.frame(b[:n]); err != nil {
			_ = l.Close()
			return total, err
		}
		total += n
		b = b[n:]
	}
	return total, nil
}
func (l *transitLink) Read(b []byte) (int, error) {
	if len(l.left) == 0 {
		select {
		case <-l.done:
			select {
			case l.left = <-l.in:
			default:
				return 0, io.EOF
			}
		case l.left = <-l.in:
		}
	}
	n := copy(b, l.left)
	l.left = l.left[n:]
	if len(l.left) == 0 {
		<-l.owed
		if err := l.frame(nil); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (l *transitLink) status() error {
	var b [1]byte
	if _, err := io.ReadFull(l, b[:]); err != nil {
		return err
	}
	switch b[0] {
	case 1:
		return nil
	case 2:
		return ErrBusy
	case 3:
		return ErrUnreachable
	}
	return ErrRefused
}
func (l *transitLink) reply(err error) error {
	code := byte(0)
	switch {
	case err == nil:
		code = 1
	case errors.Is(err, ErrBusy):
		code = 2
	case errors.Is(err, ErrUnreachable):
		code = 3
	}
	if _, e := l.Write([]byte{code}); e != nil {
		return e
	}
	return err
}

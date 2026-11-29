package noise

import (
	"bytes"
	"errors"
	"testing"
)

func mustKeypair(t *testing.T) Keypair {
	t.Helper()
	k, err := GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustNew(t *testing.T, c Config) *Handshake {
	t.Helper()
	h, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// run drives a handshake to completion and returns the first error.
func run(init, resp *Handshake) error {
	w, r := init, resp
	for !init.Done() || !resp.Done() {
		msg, err := w.WriteMessage(nil)
		if err != nil {
			return err
		}
		if _, err := r.ReadMessage(msg); err != nil {
			return err
		}
		w, r = r, w
	}
	return nil
}

func TestIK(t *testing.T) {
	a, b := mustKeypair(t), mustKeypair(t)
	prologue := []byte("network-1")

	t.Run("authenticates both sides", func(t *testing.T) {
		init := mustNew(t, Config{Pattern: IK, Initiator: true, Prologue: prologue, Static: a, RemoteStatic: b.Public})
		resp := mustNew(t, Config{Pattern: IK, Prologue: prologue, Static: b})
		if err := run(init, resp); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(resp.RemoteStatic(), a.Public) || !bytes.Equal(init.RemoteStatic(), b.Public) {
			t.Fatal("static keys not exchanged")
		}
	})

	t.Run("rejects a responder that is not the expected key", func(t *testing.T) {
		impostor := mustKeypair(t)
		init := mustNew(t, Config{Pattern: IK, Initiator: true, Prologue: prologue, Static: a, RemoteStatic: b.Public})
		resp := mustNew(t, Config{Pattern: IK, Prologue: prologue, Static: impostor})
		if err := run(init, resp); err == nil {
			t.Fatal("handshake with impostor succeeded")
		}
	})

	t.Run("rejects a different prologue", func(t *testing.T) {
		init := mustNew(t, Config{Pattern: IK, Initiator: true, Prologue: prologue, Static: a, RemoteStatic: b.Public})
		resp := mustNew(t, Config{Pattern: IK, Prologue: []byte("network-2"), Static: b})
		if err := run(init, resp); err == nil {
			t.Fatal("handshake across networks succeeded")
		}
	})

	t.Run("rejects a tampered message", func(t *testing.T) {
		init := mustNew(t, Config{Pattern: IK, Initiator: true, Prologue: prologue, Static: a, RemoteStatic: b.Public})
		resp := mustNew(t, Config{Pattern: IK, Prologue: prologue, Static: b})
		msg, err := init.WriteMessage(nil)
		if err != nil {
			t.Fatal(err)
		}
		msg[len(msg)-1] ^= 1
		if _, err := resp.ReadMessage(msg); err == nil {
			t.Fatal("tampered message accepted")
		}
	})

	t.Run("requires the remote static key", func(t *testing.T) {
		if _, err := New(Config{Pattern: IK, Initiator: true, Static: a}); err == nil {
			t.Fatal("IK initiator without remote key accepted")
		}
	})
}

func TestXXpsk3(t *testing.T) {
	a, b := mustKeypair(t), mustKeypair(t)
	psk := bytes.Repeat([]byte{7}, 32)

	t.Run("pairs with the shared secret", func(t *testing.T) {
		init := mustNew(t, Config{Pattern: XXpsk3, Initiator: true, Static: a, PSK: psk})
		resp := mustNew(t, Config{Pattern: XXpsk3, Static: b, PSK: psk})
		if err := run(init, resp); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(init.Hash(), resp.Hash()) {
			t.Fatal("handshake hashes differ")
		}
	})

	t.Run("rejects a wrong secret", func(t *testing.T) {
		init := mustNew(t, Config{Pattern: XXpsk3, Initiator: true, Static: a, PSK: psk})
		resp := mustNew(t, Config{Pattern: XXpsk3, Static: b, PSK: bytes.Repeat([]byte{8}, 32)})
		if err := run(init, resp); err == nil {
			t.Fatal("handshake with wrong secret succeeded")
		}
	})

	t.Run("requires a 32-byte secret", func(t *testing.T) {
		if _, err := New(Config{Pattern: XXpsk3, Static: a, PSK: []byte("short")}); err == nil {
			t.Fatal("short PSK accepted")
		}
	})
}

func TestLimits(t *testing.T) {
	a, b := mustKeypair(t), mustKeypair(t)
	init := mustNew(t, Config{Pattern: IK, Initiator: true, Static: a, RemoteStatic: b.Public})
	resp := mustNew(t, Config{Pattern: IK, Static: b})

	if _, err := resp.ReadMessage(make([]byte, MaxMessage+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized handshake message: %v", err)
	}
	if err := run(init, resp); err != nil {
		t.Fatal(err)
	}
	send, _ := init.Ciphers()
	if _, err := send.Encrypt(nil, nil, make([]byte, MaxMessage-tagSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized plaintext: %v", err)
	}
	if _, err := send.Encrypt(nil, nil, make([]byte, MaxMessage-tagSize)); err != nil {
		t.Fatalf("largest plaintext: %v", err)
	}
}

func TestXX(t *testing.T) {
	a, b := mustKeypair(t), mustKeypair(t)
	init := mustNew(t, Config{Pattern: XX, Initiator: true, Prologue: []byte("relay network"), Static: a})
	resp := mustNew(t, Config{Pattern: XX, Prologue: []byte("relay network"), Static: b})
	if err := run(init, resp); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(init.RemoteStatic(), b.Public) || !bytes.Equal(resp.RemoteStatic(), a.Public) {
		t.Fatal("XX did not authenticate static keys")
	}
	send, _ := init.Ciphers()
	_, recv := resp.Ciphers()
	sealed, err := send.Encrypt(nil, nil, []byte("synthetic XX payload"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := recv.Decrypt(nil, nil, sealed)
	if err != nil || string(opened) != "synthetic XX payload" {
		t.Fatal("XX transport ciphers disagree", err)
	}
	init = mustNew(t, Config{Pattern: XX, Initiator: true, Prologue: []byte("another network"), Static: a})
	resp = mustNew(t, Config{Pattern: XX, Prologue: []byte("relay network"), Static: b})
	if err := run(init, resp); err == nil {
		t.Fatal("XX accepted a different prologue")
	}
}

// Sealing and opening in place allocate nothing: transport messages are
// the hot path.
func TestTransportAllocatesNothing(t *testing.T) {
	a, b := mustKeypair(t), mustKeypair(t)
	init := mustNew(t, Config{Pattern: XX, Initiator: true, Static: a})
	resp := mustNew(t, Config{Pattern: XX, Static: b})
	if err := run(init, resp); err != nil {
		t.Fatal(err)
	}
	send, _ := init.Ciphers()
	_, recv := resp.Ciphers()
	buf := make([]byte, 1024, 1024+tagSize)
	if n := testing.AllocsPerRun(100, func() {
		sealed, err := send.Encrypt(buf[:0], nil, buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := recv.Decrypt(sealed[:0], nil, sealed); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("%v allocations per message", n)
	}
}

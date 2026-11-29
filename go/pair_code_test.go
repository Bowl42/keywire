package keywire

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

// pairingVectors are shared with the TypeScript implementation; regenerate
// them with -update.
const pairingVectors = "../testdata/vectors/pairing/codes.json"

// The browser derives the same codes from the same vectors.
func TestPairingCodeVectors(t *testing.T) {
	b, err := os.ReadFile(pairingVectors)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct{ Hash, Code string }
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for i, v := range f.Vectors {
		h, err := hex.DecodeString(v.Hash)
		if err != nil {
			t.Fatal(err)
		}
		if *guestUpdate {
			f.Vectors[i].Code = pairingCode(h)
		} else if got := pairingCode(h); got != v.Code {
			t.Errorf("%s: got %s, want %s", v.Hash, got, v.Code)
		}
	}
	if *guestUpdate {
		var out []byte
		out = append(out, "{\n  \"vectors\": [\n"...)
		for i, v := range f.Vectors {
			sep := ","
			if i == len(f.Vectors)-1 {
				sep = ""
			}
			out = fmt.Appendf(out, "    { \"hash\": %q, \"code\": %q }%s\n", v.Hash, v.Code, sep)
		}
		out = append(out, "  ]\n}\n"...)
		if err := os.WriteFile(pairingVectors, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBothSidesOfAPairingShowOneCode(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	answer := make(chan bool)
	node := newInviterWith(t, secret, DefaultLimits(), func(ctx context.Context) bool {
		select {
		case ok := <-answer:
			return ok
		case <-ctx.Done():
			return false
		}
	})
	client := newDevice(t, testNetwork)
	shown := make(chan string, 1)
	paired := make(chan error, 1)
	go func() {
		_, err := client.net.Pair(testCtx(t), node.url, node.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, func(c string) { shown <- c })
		paired <- err
	}()
	asked := <-node.codes
	if got := <-shown; got != asked || len(got) != 6 {
		t.Fatalf("device shows %q, node %q", got, asked)
	}
	// The pairing waits for its answer.
	select {
	case err := <-paired:
		t.Fatalf("paired before the answer: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	answer <- true
	if err := <-paired; err != nil {
		t.Fatal(err)
	}
}

func TestAPairingNotAnsweredInTimeFails(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	limits := DefaultLimits()
	limits.PairTimeout = 100 * time.Millisecond
	limits.PairIdle = 50 * time.Millisecond
	node := newInviterWith(t, secret, limits, func(ctx context.Context) bool {
		<-ctx.Done()
		return false
	})
	client := newDevice(t, testNetwork)
	if _, err := client.net.Pair(testCtx(t), node.url, node.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
		t.Fatal("paired without an answer")
	}
	if len(node.paired) != 0 {
		t.Fatal("unanswered pairing recorded")
	}
}

func TestADeniedPairingFails(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	node := newInviterWith(t, secret, DefaultLimits(), func(context.Context) bool { return false })
	client := newDevice(t, testNetwork)
	if _, err := client.net.Pair(testCtx(t), node.url, node.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
		t.Fatal("denied pairing succeeded")
	}
	if _, err := client.net.dial(testCtx(t), node.url, node.kp.Public); err == nil {
		t.Fatal("denied device admitted")
	}
}

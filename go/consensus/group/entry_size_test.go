package group

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/openvandra/keywire/go/consensus"
)

// An entry the document takes, up to 64 KiB, is written whatever its
// encoding in the log adds; one past it is refused.
func TestAnEntryUpToItsBoundIsWritten(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.leader()
	key := "big"
	value := strings.Repeat("\xff", testMaxEntry-len(key))
	if res := n.mustPut(nodeA, key, value); res.Code != "ok" {
		t.Fatalf("an entry at its bound: %+v", res)
	}
	if _, err := n.write(nodeA, put(key, value+"x")); !errors.Is(err, ErrFull) {
		t.Fatalf("an entry past its bound: %v", err)
	}
}

func TestSubmitChecksLedgerBeforeEntrySize(t *testing.T) {
	n := newNet(t, nodeA)
	n.form(voter(nodeA))
	n.leader()
	node := n.nodes[nodeA]
	p := testProposal{Op: nextOp(), Principal: "person", Command: put("key", "value")}
	// JSON whitespace changes the log size without changing the operation
	// or exceeding the machine's own limit on keys and values.
	oversized := func() []byte {
		data := p.Encode()
		return append(data, bytes.Repeat([]byte{' '}, consensus.MaxEntrySize+1-len(data))...)
	}
	if _, err := node.Submit(oversized()); !errors.Is(err, ErrFull) {
		t.Fatalf("new oversized proposal: %v", err)
	}
	original, err := node.Submit(p.Encode())
	if err != nil || !done(original) {
		t.Fatalf("original did not apply: %v", err)
	}
	want, err := original.Result()
	if err != nil {
		t.Fatal(err)
	}
	retry, err := node.Submit(oversized())
	if err != nil || !done(retry) {
		t.Fatalf("retry missed ledger: %v", err)
	}
	if got, err := retry.Result(); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("retry got %q, %v, want %q", got, err, want)
	}
	p.Command = put("key", "different")
	conflict, err := node.Submit(oversized())
	if err != nil || !done(conflict) {
		t.Fatalf("conflict missed ledger: %v", err)
	}
	if _, err := conflict.Result(); !errors.Is(err, ErrOpConflict) {
		t.Fatalf("conflicting retry: %v", err)
	}
}

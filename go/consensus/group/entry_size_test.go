package group

import (
	"errors"
	"strings"
	"testing"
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

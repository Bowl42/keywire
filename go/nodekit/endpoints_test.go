package nodekit

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestMergeEndpointsKeepsOrderRepeatsOnceAndCaps(t *testing.T) {
	got, err := MergeEndpoints(
		[]string{"wss://node.example", "ws://a.local:1/"},
		nil,
		[]string{"ws://a.local:1/", "ws://box.lan:7700/", "ws://[fd00::1]:7700/"},
	)
	want := []string{"wss://node.example", "ws://a.local:1/", "ws://box.lan:7700/", "ws://[fd00::1]:7700/"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
	var many []string
	for i := range 10 {
		many = append(many, fmt.Sprintf("ws://10.0.0.%d:1/", i+1))
	}
	got, err = MergeEndpoints([]string{"ws://u.example"}, many)
	if err != nil || len(got) != MaxEndpoints || got[0] != "ws://u.example" || got[1] != many[0] {
		t.Fatalf("cap: %q, %v", got, err)
	}
	if got, err := MergeEndpoints(); err != nil || got != nil {
		t.Fatalf("none: %q, %v", got, err)
	}
}

func TestMergeEndpointsRefusesAnInvalidEntry(t *testing.T) {
	for _, lists := range [][][]string{
		{{"http://a.example"}},
		{{"ws://a.example"}, {"nonsense"}},
		{{"ws://[fe80::1%25en0]:1/"}},
	} {
		if _, err := MergeEndpoints(lists...); err == nil {
			t.Errorf("%q accepted", lists)
		}
	}
	// An invalid entry past the cap is refused too: every entry is checked.
	seven := []string{"ws://a.example", "ws://b.example", "ws://c.example", "ws://d.example", "ws://e.example", "ws://f.example"}
	if _, err := MergeEndpoints(seven, []string{"bad"}); err == nil {
		t.Fatal("an invalid entry past the cap was accepted")
	}
}

// Refusing an entry costs the same however long it is: the error names it
// by index.
func TestMergeEndpointsRefusalIsBounded(t *testing.T) {
	alloc := func(n int) uint64 {
		huge := "ws://" + strings.Repeat("a", n)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := MergeEndpoints([]string{huge})
		runtime.ReadMemStats(&after)
		if err == nil || len(err.Error()) > 128 {
			t.Fatalf("error %v", err)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := alloc(1<<10), alloc(1<<22)
	if large > small+(16<<10) {
		t.Fatalf("refusing a 4 MiB endpoint allocated %d bytes, a 1 KiB one %d", large, small)
	}
}

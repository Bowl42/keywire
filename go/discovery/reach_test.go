package discovery

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestReachCodesAreUniform(t *testing.T) {
	counts := map[rune]int{}
	const draws = 6000
	for range draws {
		code := NewReachCode()
		if !ValidReach(code) || NormalizeReach(code) != code {
			t.Fatalf("drew %q", code)
		}
		for _, c := range code {
			counts[c]++
		}
	}
	if len(counts) != len(ReachAlphabet) {
		t.Fatalf("drew %d of %d characters", len(counts), len(ReachAlphabet))
	}
	// Each character is expected 1600 times; a bias of the modulo kind
	// would put some near 1700 and others near 1500.
	for c, n := range counts {
		if n < 1400 || n > 1800 {
			t.Fatalf("%q drawn %d times of an expected 1600", c, n)
		}
	}
}

type reachVectors struct {
	Alphabet string `json:"alphabet"`
	Valid    []struct {
		Typed string `json:"typed"`
		Code  string `json:"code"`
	} `json:"valid"`
	Invalid []string `json:"invalid"`
}

func TestNormalizeReachVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/vectors/discovery/reach.json")
	if err != nil {
		t.Fatal(err)
	}
	var v reachVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Alphabet != ReachAlphabet {
		t.Fatal("alphabet differs from the vectors'")
	}
	for _, c := range v.Valid {
		if got := NormalizeReach(c.Typed); got != c.Code {
			t.Errorf("NormalizeReach(%q) = %q, want %q", c.Typed, got, c.Code)
		}
	}
	for _, typed := range v.Invalid {
		if got := NormalizeReach(typed); got != "" {
			t.Errorf("NormalizeReach(%q) = %q, want none", typed, got)
		}
	}
	if ValidReach(strings.ToLower("ABCD2345")) {
		t.Fatal("a code as sent must be upper case")
	}
}

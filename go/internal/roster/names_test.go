package roster

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestNameVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/vectors/roster/names.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Valid   []struct{ Hex, Name string }
		Invalid []struct{ Hex, Why string }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Valid {
		b, _ := hex.DecodeString(c.Hex)
		if !validName(b) || string(b) != c.Name {
			t.Errorf("%q refused", c.Name)
		}
	}
	for _, c := range v.Invalid {
		b, _ := hex.DecodeString(c.Hex)
		if validName(b) {
			t.Errorf("%s (%s) accepted", c.Hex, c.Why)
		}
	}
}

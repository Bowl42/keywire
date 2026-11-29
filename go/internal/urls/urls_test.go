package urls

import (
	"encoding/json"
	"os"
	"testing"
)

type invalid struct{ URL, Why string }

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/vectors/urls.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Endpoint struct {
			Valid   []string
			Invalid []invalid
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, u := range v.Endpoint.Valid {
		if !Endpoint(u) {
			t.Errorf("endpoint %q refused", u)
		}
	}
	for _, c := range v.Endpoint.Invalid {
		if Endpoint(c.URL) {
			t.Errorf("endpoint %q (%s) accepted", c.URL, c.Why)
		}
	}
}

func TestHostPort(t *testing.T) {
	for _, s := range []string{"stun.example.com:3478", "192.0.2.1:3478", "[2001:db8::1]:3478"} {
		if !HostPort(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{"stun.example.com", "stun.example.com:", "stun.example.com:0", "[2001:db8::1]", "2001:db8::1:3478", "stun.example.com:3478/x", "STUN.example.com:3478", ":3478"} {
		if HostPort(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

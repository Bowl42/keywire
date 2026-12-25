package discovery

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openvandra/keywire/go/internal/discoverypb"
	"google.golang.org/protobuf/proto"
)

func TestPageValidation(t *testing.T) {
	for _, page := range []string{"ws://pair.example/", "https://pair.example/?query", "https://pair.example/#fragment", "https://pair.example/" + strings.Repeat("a", 128)} {
		if _, err := New(Options{Page: page}); err == nil {
			t.Errorf("accepted invalid page %q", page)
		}
		b, err := proto.Marshal(&discoverypb.DiscoveryResult{Status: discoverypb.DiscoveryStatus_DISCOVERY_STATUS_OK, Page: page})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := decodeResult(bytes.NewReader(frame(b))); err == nil {
			t.Errorf("accepted invalid result page %q", page)
		}
	}
	page := "https://pair.example:443/join"
	r, err := New(Options{Page: page})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/nearby", nil)
	req.Header.Set("Origin", "https://pair.example:443")
	w := httptest.NewRecorder()
	r.Handler().ServeHTTP(w, req)
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://pair.example:443" {
		t.Fatalf("page origin not allowed: %q", got)
	}
	status, got, err := decodeResult(bytes.NewReader(encodeResult(StatusBusy, page)))
	if err != nil || status != StatusBusy || got != page {
		t.Fatalf("result %v %q %v", status, got, err)
	}
}

package keywire

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRelayPendingLimitAndClosed(t *testing.T) {
	r := relayTestServer(t, RelayConfig{PendingHandshakes: 1})
	r.pending <- struct{}{}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://relay.example/", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("pending limit ignored")
	}
	<-r.pending
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://relay.example/", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("closed relay accepted request")
	}
}

func TestRelayInvalidConfig(t *testing.T) {
	for _, cfg := range []RelayConfig{
		{PendingHandshakes: -1}, {Sessions: -1}, {SessionsPerNetwork: -1},
		{ForwardsPerSession: -1}, {ForwardsPerNode: -1}, {HandshakeTimeout: -1}, {MaxLifetime: -1},
		{Keypair: Keypair{Public: Key{1}}},
	} {
		if _, err := NewRelay(cfg); err == nil {
			t.Fatalf("invalid config accepted: %+v", cfg)
		}
	}
}

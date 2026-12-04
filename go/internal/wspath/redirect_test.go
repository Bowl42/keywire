package wspath

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedirectNotFollowed(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(400) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer redirect.Close()
	conn, err := Dial(t.Context(), "ws"+strings.TrimPrefix(redirect.URL, "http"), 1024)
	if err == nil {
		_ = conn.Close()
		t.Fatal("redirect accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("redirect destination contacted")
	}
}

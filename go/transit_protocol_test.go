package keywire

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bowl42/keywire/go/internal/wspath"
	"github.com/coder/websocket"
)

func TestTransitProtocolList(t *testing.T) {
	_, first, _ := transitFixture(t, testNetwork)
	ordinary := relayTestServer(t, RelayConfig{})
	const native = wspath.Subprotocol
	for _, tc := range []struct {
		name   string
		relay  *Relay
		offers []string
		want   string
	}{
		{"native", first, []string{native}, native},
		{"single", first, []string{transitProtocol}, transitProtocol},
		{"list", first, []string{native + ", \t" + transitProtocol + "  "}, transitProtocol},
		{"headers", first, []string{native, " " + transitProtocol + "\t"}, transitProtocol},
		{"first", first, []string{transitProtocol + ", " + native}, transitProtocol},
		{"no-downgrade", ordinary, []string{native, transitProtocol}, ""},
		{"native-only", ordinary, []string{native}, native},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Exercise multiple header fields even though the client normally
			// combines its protocol offers into one field.
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Header.Del("Sec-WebSocket-Protocol")
				for _, value := range tc.offers {
					r.Header.Add("Sec-WebSocket-Protocol", value)
				}
				tc.relay.ServeHTTP(w, r)
			}))
			defer server.Close()
			url, err := relayNetworkURL("ws"+strings.TrimPrefix(server.URL, "http")+"/", testNetwork)
			if err != nil {
				t.Fatal(err)
			}
			ws, resp, err := websocket.Dial(testCtx(t), url, &websocket.DialOptions{Subprotocols: []string{native, transitProtocol}})
			if ws != nil {
				defer func() { _ = ws.CloseNow() }()
			}
			if tc.want == "" {
				if err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
					t.Fatalf("expected refusal, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := ws.Subprotocol(); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

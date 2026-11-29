package keywire

import (
	"errors"
	"testing"
	"time"
)

// A relay is no application peer: it refuses at once an application
// stream that a member or an owner opens on its session, rather than
// leaving it unanswered.
func TestRelayRefusesApplicationStreams(t *testing.T) {
	f := newForwardFixture(t, nil)
	r := relayTestServer(t, RelayConfig{})
	owner, _ := relayTestConnect(t, r, f.b.net)
	member, _ := relayTestConnect(t, r, f.client.net)
	for name, c := range map[string]*Conn{"owner": owner, "member": member} {
		t.Run(name, func(t *testing.T) {
			st, err := c.OpenStream(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			// The refusal may reach the stream before its write or after it.
			read := make(chan error, 1)
			if _, err := st.Write([]byte("hello")); err != nil {
				read <- err
			} else {
				go func() { _, err := st.Read(make([]byte, 1)); read <- err }()
			}
			select {
			case err := <-read:
				var reset *ResetError
				if !errors.As(err, &reset) {
					t.Fatalf("application stream not refused: %v", err)
				}
			case <-time.After(2 * time.Second):
				st.Reset(CodeCancel)
				t.Fatal("application stream left unanswered")
			}
		})
	}
}

package keywire

import (
	"time"

	"github.com/openvandra/keywire/go/internal/wspath"
)

// replaceGrace bounds how long a replaced session lingers while its Node is
// told why it is closed; a dead Node never answers.
const replaceGrace = time.Second

// replace closes a session that a newer registration of its Node took over.
// A Node that is still running learns it was replaced, so that two
// processes sharing one key do not keep displacing each other.
func (s *relaySession) replace() {
	ws, ok := s.path.(*wspath.Conn)
	if !ok {
		_ = s.conn.Close()
		return
	}
	go func() {
		t := time.AfterFunc(replaceGrace, func() { _ = s.conn.Close() })
		defer t.Stop()
		_ = ws.CloseReplaced()
		_ = s.conn.Close()
	}()
}

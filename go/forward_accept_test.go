package keywire

import (
	"testing"
	"time"
)

func TestForwardedHandshakeTimeout(t *testing.T) {
	f := newForwardFixture(t, nil, func(l *Limits) { l.HandshakeTimeout = 50 * time.Millisecond })
	st, err := f.ab.openServiceStream(testCtx(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	expectForwardReset(t, st)
}

func TestForwardedUnknownIdentityRejected(t *testing.T) {
	f := newForwardFixture(t, nil)
	unknown, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	st, err := f.ab.openServiceStream(testCtx(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialHandshake(testCtx(t), newFramedStream(st), testApp, testNetwork, unknown, f.b.kp.Public, nil, 0); err == nil {
		t.Fatal("unknown forwarded identity was admitted")
	}
}

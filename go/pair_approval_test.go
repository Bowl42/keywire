package keywire

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/noise"
)

// pairApproved pairs a fresh device that sends req with a Node whose
// Approve answers approval, and returns the Node's Config, the device's key
// and whether the pairing failed on either end.
func pairApproved(t *testing.T, req PairRequest, approval Approval) (Config, Key, error) {
	t.Helper()
	cfg := pairConfig(t)
	cfg.Approve = func(context.Context, Pairing) Approval { return approval }
	local, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	path, _, result := responderPath(t, cfg)
	_, _, err = pairHandshake(testCtx(t), testCtx(t), path, testApp, cfg.Network, local, pairSignerOf(req), cfg.Keypair.Public, pairSecret, req, nil, time.Second)
	if got := <-result; err == nil {
		err = got.err
	}
	return cfg, local.Public, err
}

func memberOf(r *Roster, key Key) (Member, bool) {
	for _, m := range r.Members() {
		if m.Key == key {
			return m, true
		}
	}
	return Member{}, false
}

// The terms Approve sets are the member record's: a device let in at once
// for a short time, as a handoff does, is a temporary member until then,
// and one let in on no terms is a member for DefaultMemberLifetime.
func TestApprovalTermsMakeTheMemberRecord(t *testing.T) {
	device := PairRequest{Kind: PairDevice, Name: "Phone"}
	meta := bytes.Repeat([]byte{7}, MaxMeta)
	// The roster keeps milliseconds.
	now := time.Now().Truncate(time.Millisecond)
	for name, c := range map[string]struct {
		approval  Approval
		earliest  time.Time
		latest    time.Duration
		temporary bool
	}{
		"default":                    {Approval{Allow: true}, now.Add(DefaultMemberLifetime), DefaultMemberLifetime, false},
		"temporary":                  {Approval{Allow: true, Expires: now.Add(TemporaryMember), Temporary: true}, now.Add(TemporaryMember), 0, true},
		"expires":                    {Approval{Allow: true, Expires: now.Add(time.Hour)}, now.Add(time.Hour), 0, false},
		"temporary on default terms": {Approval{Allow: true, Temporary: true}, now.Add(DefaultMemberLifetime), DefaultMemberLifetime, true},
	} {
		t.Run(name, func(t *testing.T) {
			c.approval.Meta = meta
			cfg, key, err := pairApproved(t, device, c.approval)
			if err != nil {
				t.Fatal(err)
			}
			m, ok := memberOf(cfg.Roster, key)
			if !ok {
				t.Fatal("approved device is not a member")
			}
			// An explicit Expires is kept exactly; the default one counts
			// from when the grant was made.
			lapse := time.UnixMilli(int64(m.ExpiresMs))
			latest := c.earliest
			if c.latest != 0 {
				latest = time.Now().Add(c.latest)
			}
			if m.Temporary != c.temporary || lapse.Before(c.earliest) || lapse.After(latest) || !bytes.Equal(m.Meta, meta) {
				t.Fatalf("member %+v, expiring %v, want between %v and %v", m, lapse, c.earliest, latest)
			}
		})
	}
}

// An approval that does not allow, or allows on terms a pairing cannot
// have, lets no one in: a Node joins as an owner, which neither expires,
// nor is temporary, nor carries Meta, and a device's membership must end
// after now and carry at most MaxMeta bytes of it.
func TestApprovalRefusals(t *testing.T) {
	device := PairRequest{Kind: PairDevice, Name: "Phone"}
	node := PairRequest{Kind: PairNode, Name: "Studio Mac", SigningKey: NewSigner([32]byte{45}).Public()}
	for name, c := range map[string]struct {
		req      PairRequest
		approval Approval
	}{
		"device not allowed":        {device, Approval{}},
		"device not allowed, terms": {device, Approval{Expires: time.Now().Add(time.Hour), Temporary: true}},
		"device expired":            {device, Approval{Allow: true, Expires: time.Now().Add(-time.Minute)}},
		"device expiring now":       {device, Approval{Allow: true, Expires: time.Now()}},
		"node not allowed":          {node, Approval{}},
		"node expiring":             {node, Approval{Allow: true, Expires: time.Now().Add(time.Hour)}},
		"node temporary":            {node, Approval{Allow: true, Temporary: true}},
		"device meta too long":      {device, Approval{Allow: true, Meta: make([]byte, MaxMeta+1)}},
		"node meta":                 {node, Approval{Allow: true, Meta: []byte{1}}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, key, err := pairApproved(t, c.req, c.approval)
			if err == nil {
				t.Fatal("paired")
			}
			if _, _, ok := cfg.Roster.Admit(key); ok {
				t.Fatal("refused device admitted")
			}
			if len(cfg.Roster.Owners()) != 1 {
				t.Fatal("refused Node made an owner")
			}
		})
	}
}

// Only patterns 2, an invite, and 3, a knock, pair; any other is refused
// before Approve is asked.
func TestPairingPatternsBeyondInviteAndKnockAreRefused(t *testing.T) {
	for _, pattern := range []byte{0, 4, 6, 0xff} {
		cfg := pairConfig(t)
		cfg.Approve = func(context.Context, Pairing) Approval {
			t.Errorf("pattern %d reached Approve", pattern)
			return Approval{Allow: true}
		}
		local, _ := GenerateKeypair()
		hs, err := noise.New(noise.Config{Pattern: noise.XXpsk3, Initiator: true, Prologue: prologue(testApp, cfg.Network, pattern), Static: local.noise(), PSK: pairSecret})
		if err != nil {
			t.Fatal(err)
		}
		first, err := hs.WriteMessage(nil)
		if err != nil {
			t.Fatal(err)
		}
		path, _, result := responderPath(t, cfg)
		if err := path.Write(testCtx(t), append([]byte{wireVersion, pattern}, first...)); err != nil {
			t.Fatal(err)
		}
		if got := <-result; got.err == nil {
			t.Fatalf("pattern %d accepted", pattern)
		}
		// acceptPair itself, as a relay's pairing calls it, refuses them too.
		if _, _, err := acceptPair(testCtx(t), testCtx(t), nil, cfg, first, pattern, true, true); err == nil {
			t.Fatalf("acceptPair took pattern %d", pattern)
		}
	}
}

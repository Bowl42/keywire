package keywire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

var guestUpdate = flag.Bool("update", false, "regenerate shared guest vectors")

const guestVectorDir = "../testdata/vectors/guest"

type guestTokenVector struct {
	Name     string `json:"name"`
	Network  string `json:"network"`
	Now      int64  `json:"now_ms"`
	Token    string `json:"token"`
	Accepted bool   `json:"accepted"`
}
type guestHelloVector struct {
	Name     string `json:"name"`
	Network  string `json:"serving_network"`
	Now      int64  `json:"now_ms"`
	Node     string `json:"serving_node_key"`
	Remote   string `json:"remote_static"`
	Hello    string `json:"guest_hello"`
	Accepted bool   `json:"accepted"`
}

func guestHex(b []byte) string { return hex.EncodeToString(b) }
func guestUnhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func guestVectorFile(t *testing.T, name string, value any) {
	t.Helper()
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join(guestVectorDir, name+".json")
	if *guestUpdate {
		if err := os.MkdirAll(guestVectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, b) {
		t.Fatalf("%s is stale; run go test -run TestGuestVectors -update", path)
	}
}

func TestGuestVectors(t *testing.T) {
	f := newGuestFixture(t, time.UnixMilli(1900000000000))
	var tokens []guestTokenVector
	add := func(name string, w *wirepb.Token, network NetworkID, accepted bool) {
		tokens = append(tokens, guestTokenVector{name, guestHex(network[:]), f.now.UnixMilli(), guestHex(encodeGuest(t, w)), accepted})
	}
	for _, kind := range []TokenKind{TokenInvite, TokenShare} {
		prefix := map[TokenKind]string{TokenInvite: "invite", TokenShare: "share"}[kind]
		base := f.token(t, kind)
		add(prefix, base, f.s.cfg.Network, true)
		for _, field := range []string{"node", "share", "grant", "expires", "invite-key", "grantee", "kind"} {
			p := f.payload(kind)
			switch field {
			case "node":
				p.NodeId = nil
			case "share":
				p.ShareId = nil
			case "grant":
				p.Grant = nil
			case "expires":
				p.ExpiresMs = f.now.UnixMilli()
			case "invite-key":
				if kind == TokenInvite {
					p.InviteKey = nil
				} else {
					p.InviteKey = f.private[32:]
				}
			case "grantee":
				if kind == TokenShare {
					p.Grantee = nil
				} else {
					p.Grantee = f.g.cfg.Network[:]
				}
			case "kind":
				p.Kind = 0
			}
			add(prefix+"-invalid-"+field, rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, base.Chain), f.s.cfg.Network, false)
		}
		tampered := proto.Clone(base).(*wirepb.Token)
		tampered.Envelope[len(tampered.Envelope)-1] ^= 1
		add(prefix+"-tampered", tampered, f.s.cfg.Network, false)
		add(prefix+"-foreign-network", base, f.g.cfg.Network, false)
		long := proto.Clone(base).(*wirepb.Token)
		for len(long.Chain) < 17 {
			long.Chain = append(long.Chain, base.Chain[0])
		}
		add(prefix+"-long-chain", long, f.s.cfg.Network, false)
		oversized := proto.Clone(base).(*wirepb.Token)
		oversized.Envelope = append(oversized.Envelope, make([]byte, 8193-len(oversized.Envelope))...)
		add(prefix+"-oversized", oversized, f.s.cfg.Network, false)
	}
	// An invite lives at most a day, with five minutes for the clocks.
	longest := MaxInviteLifetime + roster.MemberGrace
	for _, c := range []struct {
		name string
		life time.Duration
	}{{"invite-longest-life", longest}, {"invite-life-too-long", longest + time.Millisecond}} {
		p := f.payload(TokenInvite)
		p.ExpiresMs = f.now.Add(c.life).UnixMilli()
		add(c.name, rawGuestToken(t, f.s.cfg.Signer, f.s.cfg.Network, p, f.token(t, TokenInvite).Chain), f.s.cfg.Network, c.life == longest)
	}
	guestVectorFile(t, "tokens", tokens)
	for _, v := range tokens {
		t.Run("token/"+v.Name, func(t *testing.T) {
			_, err := VerifyToken(guestUnhex(t, v.Token), NetworkID(guestUnhex(t, v.Network)), time.UnixMilli(v.Now))
			if (err == nil) != v.Accepted {
				t.Fatalf("accepted=%v err=%v", v.Accepted, err)
			}
		})
	}
	var hellos []guestHelloVector
	for _, c := range guestHelloCases(t, f) {
		hellos = append(hellos, guestHelloVector{c.name, guestHex(f.s.cfg.Network[:]), f.now.UnixMilli(), guestHex(f.s.cfg.Keypair.Public[:]), guestHex(c.key.Public[:]), guestHex(encodeGuest(t, c.hello)), !c.refused})
	}
	guestVectorFile(t, "hello", hellos)
	for _, v := range hellos {
		t.Run("hello/"+v.Name, func(t *testing.T) {
			var h wirepb.GuestHello
			if err := proto.Unmarshal(guestUnhex(t, v.Hello), &h); err != nil {
				t.Fatal(err)
			}
			_, err := admitGuest(f.s.cfg, &h, Key(guestUnhex(t, v.Remote)), time.UnixMilli(v.Now))
			if (err == nil) != v.Accepted {
				t.Fatalf("accepted=%v err=%v", v.Accepted, err)
			}
		})
	}
}

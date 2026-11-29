package keywire

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// inviter is a device with one invite open, admitting whoever paired.
type inviter struct {
	*device
	mu     sync.Mutex
	secret []byte
	// extra, if set, are the open invites in place of secret's one.
	extra  []Invite
	paired map[Key]bool
	refuse bool
	// codes receives the code of each pairing; answer, if set, decides it
	// in place of the inviter's own rules.
	codes  chan string
	answer func(ctx context.Context) bool
	// asked hears each pairing Approve was asked about, while it has room.
	asked chan Pairing
}

func newInviter(t *testing.T, secret []byte) *inviter {
	t.Helper()
	return newInviterWith(t, secret, DefaultLimits(), nil)
}

func newInviterWith(t *testing.T, secret []byte, limits Limits, answer func(ctx context.Context) bool) *inviter {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	in := &inviter{secret: secret, paired: map[Key]bool{}, codes: make(chan string, 4), answer: answer, asked: make(chan Pairing, 4)}
	n, err := New(Config{
		App:     testApp,
		Network: testNetwork, Keypair: kp, Limits: limits,
		Roster: networkRoster(t, testNetwork), Signer: testSigner,
		Invites: func() []Invite {
			in.mu.Lock()
			defer in.mu.Unlock()
			if in.extra != nil {
				return in.extra
			}
			return oneInvite(in.secret)
		},
		// It lets in only devices with its invite, never a knock.
		Approve: func(ctx context.Context, p Pairing) Approval {
			select {
			case in.asked <- p:
			default:
			}
			if p.Method != PairInvite {
				return Approval{}
			}
			in.codes <- p.Code
			if in.answer != nil && !in.answer(ctx) {
				return Approval{}
			}
			in.mu.Lock()
			defer in.mu.Unlock()
			if in.refuse || in.secret == nil {
				return Approval{}
			}
			in.paired[p.Key], in.secret = true, nil
			return Approval{Allow: true}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(n)
	t.Cleanup(func() { _ = n.Close(); srv.Close() })
	in.device = &device{kp: kp, net: n, url: "ws" + strings.TrimPrefix(srv.URL, "http")}
	return in
}

func TestPairThenDial(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	node := newInviter(t, secret)
	client := newDevice(t, testNetwork)
	if _, err := client.net.dial(testCtx(t), node.url, node.kp.Public); err == nil {
		t.Fatal("unpaired device admitted")
	}
	grantTest(t, node.net.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: node.kp.Public, Name: "Inviter"})
	if _, err := client.net.cfg.Roster.Apply(node.net.cfg.Roster.Records()); err != nil {
		t.Fatal(err)
	}
	credentials, err := client.net.Pair(testCtx(t), node.url, node.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The pairing admits this Network's device in its own roster, and
	// leaves it connected to the Node.
	if role, _, ok := client.net.cfg.Roster.Admit(client.kp.Public); !ok || role != RoleMember {
		t.Fatal("pairing left the device's own roster without its credentials")
	}
	c := pairedConn(t, client.net, node.kp.Public)
	if c.Peer().Role != RoleOwner || c.Peer().Node == (NodeID{}) || c.Peer().Node != nodeOf(client.net, node.kp.Public) {
		t.Fatalf("paired owner: %+v", c.Peer())
	}
	// Approve was asked about an invite pairing that came directly.
	if asked := <-node.asked; asked.Method != PairInvite || asked.Relayed || asked.Key != client.kp.Public || asked.Request.Name != "Phone" {
		t.Fatalf("Approve asked about %+v", asked)
	}
	fresh, err := OpenRoster(testNetwork, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Apply(credentials); err != nil {
		t.Fatal(err)
	}
	if role, _, ok := fresh.Admit(client.kp.Public); !ok || role != RoleMember {
		t.Fatal("Go pairing returned unusable credentials")
	}
	accepted, err := node.net.acceptConn(testCtx(t))
	if err != nil || accepted.Peer().Key != client.kp.Public || accepted.Peer().Role != RoleMember || accepted.Peer().Name != "Phone" || accepted.Peer().Node != (NodeID{}) {
		t.Fatalf("accepted %v, %v", accepted, err)
	}
	echo(t, c, accepted)
	if _, err := client.net.dial(testCtx(t), node.url, node.kp.Public); err != nil {
		t.Fatalf("paired device refused: %v", err)
	}
	other := newDevice(t, testNetwork)
	if _, err := other.net.Pair(testCtx(t), node.url, node.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
		t.Fatal("invite used twice")
	}
}

func TestPairRejections(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	client := newDevice(t, testNetwork)

	node := newInviter(t, secret)
	if _, err := client.net.Pair(testCtx(t), node.url, node.kp.Public, []byte("wrong secret wrong secret wrong!"), PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
		t.Error("wrong secret paired")
	}
	if len(node.paired) != 0 {
		t.Error("wrong secret recorded")
	}

	closed := newInviter(t, nil)
	if _, err := client.net.Pair(testCtx(t), closed.url, closed.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
		t.Error("paired without an open invite")
	}

	refusing := newInviter(t, secret)
	refusing.refuse = true
	if _, err := client.net.Pair(testCtx(t), refusing.url, refusing.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
		t.Error("refused pairing succeeded")
	}

	impostor := newInviter(t, secret)
	if _, err := client.net.Pair(testCtx(t), impostor.url, node.kp.Public, secret, PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
		t.Error("paired with a device other than the invited one")
	}
	if len(impostor.paired) != 0 {
		t.Error("impostor learned the secret's proof")
	}
}

// echo checks that a stream opened on dialer reaches acceptor and back.
func echo(t *testing.T, dialer, acceptor *Conn) {
	t.Helper()
	go func() {
		st, err := acceptor.acceptStream(testCtx(t))
		if err != nil {
			return
		}
		_, _ = io.Copy(st, st)
		_ = st.CloseWrite()
	}()
	st, err := dialer.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	if got, err := io.ReadAll(st); err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

package keywire

import (
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A Node of the published 0.6.1, which states no measured paths feature,
// is reached as before by a Node that measures paths: nothing is brought
// up beside the best connection, and a forwarded one below it is retired
// by both ends, while streams carry on.
func TestPathWithAPublishedLegacyNode(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "legacy-peer")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	build.Dir = "../interop/legacy"
	// Dependencies are setup inputs; the tests themselves never fetch them.
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build published legacy peer: %v\n%s", err, output)
	}
	const app = "relay-interop"
	seed := [32]byte{77}
	founder := NewSigner(seed)
	network := GenesisNetwork(founder.Public())
	legacy, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	r, err := OpenRoster(network, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, r, founder, Grant{Kind: GrantOwnerAdd, Signing: founder.Public(), Noise: legacy.Public, Name: "Legacy"})
	echo := Extension{Service: 16, Serve: func(_ *Conn, st *Stream) { defer func() { _ = st.Close() }(); _, _ = io.Copy(st, st) }}
	var forwards atomic.Int32
	node := func(i int) (*Network, Key, string) {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		signer := NewSigner([32]byte{byte(80 + i)})
		grantTest(t, r, founder, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Name: "Current"})
		own, err := OpenRoster(network, MemoryRosterStore(), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{App: app, Network: network, Keypair: kp, Signer: signer, Roster: own, Extensions: []Extension{echo}, Passive: true}
		if i == 0 {
			cfg.tracking = func(c *Conn) {
				if c.peer.Key == legacy.Public && c.peer.Forwarded {
					forwards.Add(1)
				}
			}
		}
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(n)
		t.Cleanup(func() { server.Close(); _ = n.Close() })
		return n, kp.Public, "ws" + strings.TrimPrefix(server.URL, "http")
	}
	a, _, _ := node(0)
	via, viaKey, viaURL := node(1)
	for _, n := range []*Network{a, via} {
		if _, err := n.cfg.Roster.Apply(r.Records()); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.CommandContext(t.Context(), bin)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close(); _ = cmd.Wait() }()
	if err := json.NewEncoder(input).Encode(struct {
		Network NetworkID
		Keypair Keypair
		Seed    [32]byte
		Records [][]byte
		Relays  []string
	}{network, legacy, seed, r.Records(), nil}); err != nil {
		t.Fatal(err)
	}
	var ready struct{ URL string }
	if err := json.NewDecoder(output).Decode(&ready); err != nil {
		t.Fatal(err)
	}

	// The direct path is slow, the one through the other Node fast: a
	// forwarded path would be brought up, were the feature not missing.
	slow := delayProxy(t, strings.TrimPrefix(ready.URL, "ws://"), 50*time.Millisecond)
	ctx := t.Context()
	for _, step := range []error{
		via.Connect(ctx, ready.URL, legacy.Public),
		a.Connect(ctx, viaURL, viaKey),
		a.Connect(ctx, "ws://"+slow, legacy.Public),
	} {
		if step != nil {
			t.Fatal(step)
		}
	}
	direct := a.primary(legacy.Public)
	if direct == nil || direct.peer.Forwarded || direct.features&featureAlternates != 0 {
		t.Fatalf("direct connection %+v", direct)
	}
	openEcho := func() {
		t.Helper()
		st, err := a.OpenExtensionStream(ctx, legacy.Public, 16)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if _, err := io.WriteString(st, "synthetic echo"); err != nil {
			t.Fatal(err)
		}
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(io.LimitReader(st, 128)); err != nil || string(got) != "synthetic echo" {
			t.Fatalf("echo: %q, %v", got, err)
		}
	}
	// In use and measured for longer than a look for forwarded paths
	// takes, the legacy Node gets none.
	openEcho()
	time.Sleep(4 * measureEvery)
	openEcho()
	time.Sleep(2 * measureEvery)
	a.mu.Lock()
	rtt, measured := direct.rtts.estimate()
	a.mu.Unlock()
	if !measured || rtt < 100*time.Millisecond {
		t.Fatalf("direct round trip %v, measured %v", rtt, measured)
	}
	if forwards.Load() != 0 {
		t.Fatal("a forwarded path was brought up to a Node without the feature")
	}
	// One made anyway, as a race's late winner, is ranked as before.
	forwarded, err := a.dialVia(ctx, a.carrier(viaKey), legacy.Public)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !forwarded.sess.GoingAway() && forwarded.Err() == nil {
		if time.Now().After(deadline) {
			t.Fatal("a forwarded connection below the best stayed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if a.primary(legacy.Public) != direct {
		t.Fatal("new streams left the direct connection")
	}
	openEcho()
}

// delayProxy forwards TCP connections to target, delaying what it carries
// each way by delay, and returns its address.
func delayProxy(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	pipe := func(dst, src net.Conn) {
		defer func() { _ = dst.Close(); _ = src.Close() }()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			time.Sleep(delay)
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			t.Cleanup(func() { _ = c.Close(); _ = up.Close() })
			go pipe(up, c)
			go pipe(c, up)
		}
	}()
	return l.Addr().String()
}

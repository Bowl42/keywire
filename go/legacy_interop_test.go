package keywire_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	kw "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/nodekit"
)

type legacyCommand struct {
	Kind, URL string
	Key       kw.Key
	Records   [][]byte
	Token     []byte
}
type legacyResponse struct {
	URL, Error string
	Token      []byte
}
type interopGuests struct{}

func (interopGuests) Admit([16]byte, kw.Grantee) ([]byte, time.Time, bool) {
	return []byte("echo"), time.Time{}, true
}
func (interopGuests) Accept(context.Context, kw.AcceptRequest) ([]byte, error) {
	return nil, kw.ErrRefused
}

func TestPublishedLegacyRelayInterop(t *testing.T) {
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
	first, err := nodekit.Open(nodekit.MemoryIdentity(), kw.MemoryRosterStore(), nodekit.Self{Name: "Synthetic legacy owner"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := kw.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	signer := kw.NewSigner([32]byte{91})
	if err := first.Roster.Grant(first.Identity.Signer(), kw.Grant{Kind: kw.GrantOwnerAdd, Signing: signer.Public(), Noise: kp.Public, Name: "Synthetic current owner"}); err != nil {
		t.Fatal(err)
	}
	urls := make([]string, 5)
	for i := range urls {
		relay, err := kw.NewRelay(kw.RelayConfig{})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(relay)
		t.Cleanup(func() { server.Close(); _ = relay.Close() })
		urls[i] = "ws" + strings.TrimPrefix(server.URL, "http")
	}
	if err := first.Roster.Grant(signer, kw.Grant{Kind: kw.GrantNode, Name: "Synthetic current owner", Relays: urls[:2]}); err != nil {
		t.Fatal(err)
	}
	ext := kw.Extension{Service: 16, Guests: true, Serve: func(_ *kw.Conn, st *kw.Stream) { defer func() { _ = st.Close() }(); _, _ = io.Copy(st, st) }}
	n, err := kw.New(kw.Config{App: "relay-interop", Network: first.Identity.Network, Keypair: kp, Signer: signer, Roster: first.Roster, Relays: func() []string { return urls }, Guests: interopGuests{}, AnonymousGuestsOnly: true, Extensions: []kw.Extension{ext}, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	server := httptest.NewServer(n)
	defer server.Close()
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
	enc, dec := json.NewEncoder(input), json.NewDecoder(output)
	if err := enc.Encode(struct {
		Network kw.NetworkID
		Keypair kw.Keypair
		Seed    [32]byte
		Records [][]byte
		Relays  []string
	}{first.Identity.Network, first.Identity.Keypair, first.Identity.Seed, first.Roster.Records(), urls[:2]}); err != nil {
		t.Fatal(err)
	}
	var ready legacyResponse
	if err := dec.Decode(&ready); err != nil {
		t.Fatal(err)
	}
	request := func(command legacyCommand) legacyResponse {
		t.Helper()
		if err := enc.Encode(command); err != nil {
			t.Fatal(err)
		}
		var response legacyResponse
		if err := dec.Decode(&response); err != nil {
			t.Fatal(err)
		}
		if response.Error != "" {
			t.Fatal(response.Error)
		}
		return response
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request(legacyCommand{Kind: "dial", URL: "ws" + strings.TrimPrefix(server.URL, "http"), Key: kp.Public, Records: first.Roster.Records()})
	if err := n.Connect(ctx, ready.URL, first.Identity.Keypair.Public); err != nil {
		t.Fatal(err)
	}
	st, err := n.OpenExtensionStream(ctx, first.Identity.Keypair.Public, 16)
	if err != nil {
		t.Fatal(err)
	}
	checkInteropEcho(t, st)
	deadline := time.Now().Add(5 * time.Second)
	for {
		all := true
		for _, state := range n.RelayStatus() {
			all = all && state.Connected
		}
		if all {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("five relay registrations did not converge")
		}
		time.Sleep(time.Millisecond)
	}
	token, err := n.SignShare([16]byte{1}, kw.Grantee{ID: [32]byte(first.Identity.Keypair.Public), Anonymous: true}, []byte("echo"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range urls {
		request(legacyCommand{Kind: "guest", URL: url, Key: kp.Public, Token: token})
	}
	share := request(legacyCommand{Kind: "share", Key: kp.Public}).Token
	guest, err := kw.DialAnonymousRelay(ctx, "relay-interop", urls[0], first.Identity.Network, first.Identity.Keypair.Public, kp, share, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guest.Close() }()
	st, err = guest.OpenExtensionStream(ctx, 16)
	if err != nil {
		t.Fatal(err)
	}
	if r := st.Route(); r.ConnID != guest.ID() || r.Kind != "relayed" || r.Via != urls[0] || r.Second != "" {
		t.Fatal("wrong guest relay route")
	}
	checkInteropEcho(t, st)
	path := filepath.Join(t.TempDir(), "relays.json")
	if err := nodekit.RelayFile(path).Save(urls); err != nil {
		t.Fatal(err)
	}
	request(legacyCommand{Kind: "load", URL: path})
}
func checkInteropEcho(t *testing.T, st *kw.Stream) {
	t.Helper()
	defer func() { _ = st.Close() }()
	if _, err := io.WriteString(st, "synthetic echo"); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(st, 128))
	if err != nil || string(data) != "synthetic echo" {
		t.Fatalf("echo: %q, %v", data, err)
	}
}

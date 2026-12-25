// This process uses the published transport to exercise both wire directions.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"time"

	kw "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/nodekit"
)

type setup struct {
	Network kw.NetworkID
	Keypair kw.Keypair
	Seed    [32]byte
	Records [][]byte
	Relays  []string
}
type command struct {
	Kind    string
	URL     string
	Key     kw.Key
	Records [][]byte
	Token   []byte
}
type guests struct{}

func (guests) Admit([16]byte, kw.Grantee) ([]byte, time.Time, bool) {
	return []byte("echo"), time.Time{}, true
}
func (guests) Accept(context.Context, kw.AcceptRequest) ([]byte, error) { return nil, kw.ErrRefused }
func main() {
	input := json.NewDecoder(io.LimitReader(os.Stdin, 4<<20))
	output := json.NewEncoder(os.Stdout)
	var init setup
	must(input.Decode(&init))
	roster, err := kw.OpenRoster(init.Network, kw.MemoryRosterStore(), time.Now)
	must(err)
	_, err = roster.Apply(init.Records)
	must(err)
	var changes atomic.Int64
	_, err = roster.Watch(func() { changes.Add(1) })
	must(err)
	ext := kw.Extension{Service: 16, Guests: true, Serve: func(_ *kw.Conn, st *kw.Stream) { defer func() { _ = st.Close() }(); _, _ = io.Copy(st, st) }}
	n, err := kw.New(kw.Config{App: "relay-interop", Network: init.Network, Keypair: init.Keypair, Signer: kw.NewSigner(init.Seed), Roster: roster, Relays: func() []string { return init.Relays }, Guests: guests{}, AnonymousGuestsOnly: true, Extensions: []kw.Extension{ext}, Passive: true})
	must(err)
	defer func() { _ = n.Close() }()
	server := httptest.NewServer(n)
	defer server.Close()
	must(output.Encode(map[string]string{"url": "ws" + strings.TrimPrefix(server.URL, "http")}))
	for {
		var cmd command
		if err := input.Decode(&cmd); err == io.EOF {
			return
		} else {
			must(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var result error
		var token []byte
		switch cmd.Kind {
		case "dial":
			_, result = roster.Apply(cmd.Records)
			if result == nil {
				result = n.Connect(ctx, cmd.URL, cmd.Key)
			}
			if result == nil {
				var st *kw.Stream
				st, result = n.OpenExtensionStream(ctx, cmd.Key, 16)
				if result == nil {
					result = echo(st)
				}
			}
		case "guest":
			var c *kw.Conn
			c, result = kw.DialAnonymousRelay(ctx, "relay-interop", cmd.URL, init.Network, cmd.Key, init.Keypair, cmd.Token, nil)
			if result == nil {
				var st *kw.Stream
				st, result = c.OpenExtensionStream(ctx, 16)
				if result == nil {
					result = echo(st)
				}
				_ = c.Close()
			}
		case "apply":
			_, result = roster.Apply(cmd.Records)
		case "load":
			_, result = nodekit.OpenRelays(nodekit.RelayFile(cmd.URL))
		case "share":
			token, result = n.SignShare([16]byte{1}, kw.Grantee{ID: [32]byte(cmd.Key), Anonymous: true}, []byte("echo"), time.Time{})
		default:
			result = fmt.Errorf("unknown test command")
		}
		cancel()
		response := struct {
			Error string
			Token []byte
			// Records are what the roster holds now, Changes how often it has
			// changed since the peer was ready.
			Records [][]byte
			Changes int64
		}{Token: token, Records: roster.Records(), Changes: changes.Load()}
		if result != nil {
			response.Error = result.Error()
		}
		must(output.Encode(response))
	}
}
func echo(st *kw.Stream) error {
	defer func() { _ = st.Close() }()
	if _, err := io.WriteString(st, "synthetic echo"); err != nil {
		return err
	}
	if err := st.CloseWrite(); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(st, 128))
	if err == nil && string(data) != "synthetic echo" {
		return fmt.Errorf("wrong echo: %q", data)
	}
	return err
}
func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

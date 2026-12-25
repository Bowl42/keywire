// Command chat pairs two devices and lets them exchange lines of text.
//
// One device hosts and prints an invite:
//
//	go run ./examples/chat host
//
// Another joins with it, and both show a code to compare before the host
// lets it in:
//
//	go run ./examples/chat join <invite>
//
// With -relay, the host also registers at a relay, through which devices
// that cannot reach it directly join (this one, or ts/examples/chat). With -dir,
// the host keeps its Network on disk; otherwise each run is a new one.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/nodekit"
)

// app is this example's application identifier; devices of other
// applications never connect to it.
const app = "example.chat"

// maxLine bounds one line of chat.
const maxLine = 4096

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch os.Args[1] {
	case "host":
		err = host(ctx, os.Args[2:])
	case "join":
		err = join(ctx, os.Args[2:])
	default:
		usage()
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "chat:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: chat host [-listen addr] [-url ws://...] [-relay wss://...] [-dir dir]\n       chat join [-name name] <invite>")
	os.Exit(2)
}

// Invite is what a joining device needs: where the host is, who it is, and
// the secret that proves it was invited. It is printed as base64url JSON.
type Invite struct {
	URL     string `json:"url"`
	Relay   string `json:"relay,omitempty"`
	Network string `json:"network"`
	Key     string `json:"key"`
	Node    string `json:"node"`
	Secret  string `json:"secret"`
}

func host(ctx context.Context, args []string) error {
	fl := flag.NewFlagSet("host", flag.ExitOnError)
	listen := fl.String("listen", ":7700", "address to accept devices on")
	public := fl.String("url", "", "ws:// URL at which joining devices reach -listen; guessed if empty")
	relay := fl.String("relay", "", "wss:// URL of a relay to register at")
	name := fl.String("name", "Host", "this device's name")
	dir := fl.String("dir", "", "directory to keep the Network in across runs; none if empty")
	_ = fl.Parse(args)

	// The host is the Network's first owner: its signing key names the
	// Network, and it signs the record that admits each device it lets in.
	// With -dir it keeps them, and the devices it let in, across runs.
	ids, rosters := nodekit.MemoryIdentity(), keywire.MemoryRosterStore()
	if *dir != "" {
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			return err
		}
		ids, rosters = nodekit.IdentityFile(filepath.Join(*dir, "identity.json")), nodekit.RosterFile(filepath.Join(*dir, "roster.json"))
	}
	self, err := nodekit.Open(ids, rosters, nodekit.Self{Name: *name}, nil)
	if err != nil {
		return err
	}
	signer, network, kp, roster := self.Identity.Signer(), self.Identity.Network, self.Identity.Keypair, self.Roster
	if *relay != "" {
		// Its record names the relay, so that devices find it there by its
		// key, as they find any Node in the roster.
		p := &nodekit.Publisher{Node: self}
		if err := p.Set(nodekit.Record{Self: nodekit.Self{Name: *name}, Relays: []string{*relay}}); err != nil {
			return err
		}
		if err := p.Flush(); err != nil {
			return err
		}
	}
	node, _ := roster.NodeOf(kp.Public)

	var open = []keywire.Invite{{}}
	if _, err := rand.Read(open[0].ID[:]); err != nil {
		return err
	}
	if _, err := rand.Read(open[0].Secret[:]); err != nil {
		return err
	}
	secret := open[0].Secret[:]
	lines := stdinLines()
	// asks carries the answer channel of a device waiting to be let in.
	asks := make(chan chan string)
	room := newRoom()
	cfg := keywire.Config{
		App: app, Network: network, Keypair: kp, Roster: roster, Signer: signer,
		Limits: keywire.DefaultLimits(),
		// The invite stays open: every device that proves its secret and
		// whose code a person confirms here is let in.
		Invites: func() []keywire.Invite { return open },
		Approve: func(ctx context.Context, p keywire.Pairing) keywire.Approval {
			// One device asks at a time; the next line typed answers it.
			answer := make(chan string, 1)
			select {
			case asks <- answer:
			case <-ctx.Done():
				return keywire.Approval{}
			}
			fmt.Printf("%q wants to join, showing code %s. Same code there? [y/N] ", p.Request.Name, p.Code)
			select {
			case line := <-answer:
				return keywire.Approval{Allow: strings.EqualFold(strings.TrimSpace(line), "y")}
			case <-ctx.Done():
				fmt.Println()
				return keywire.Approval{}
			}
		},
	}
	if *relay != "" {
		cfg.Relays = func() []string { return []string{*relay} }
	}
	n, err := keywire.New(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = n.Close() }()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: n, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	url := *public
	if url == "" {
		url = guessURL(ln.Addr().(*net.TCPAddr).Port)
	}
	invite, err := json.Marshal(Invite{
		URL: url, Relay: *relay,
		Network: hexOf(network[:]), Key: kp.Public.String(), Node: node.String(), Secret: hexOf(secret),
	})
	if err != nil {
		return err
	}
	code := base64.RawURLEncoding.EncodeToString(invite)
	fmt.Printf("Hosting at %s. Join with:\n\n  go run ./examples/chat join %s\n\n", url, code)
	fmt.Println("Type a line to send it to every device that joined.")

	go func() {
		for {
			st, err := n.AcceptStream(ctx)
			if err != nil {
				return
			}
			go room.serve(st, n.Path(st.Peer().Key))
		}
	}()
	for {
		select {
		case answer := <-asks:
			// Further asks wait until the next line answers this one.
			select {
			case line, ok := <-lines:
				if !ok {
					return nil
				}
				answer <- line
			case <-ctx.Done():
				return ctx.Err()
			}
		case line, ok := <-lines:
			if !ok {
				return nil
			}
			room.say(*name, line)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func join(ctx context.Context, args []string) error {
	fl := flag.NewFlagSet("join", flag.ExitOnError)
	name := fl.String("name", "Guest", "this device's name")
	_ = fl.Parse(args)
	if fl.NArg() != 1 {
		usage()
	}
	raw, err := base64.RawURLEncoding.DecodeString(fl.Arg(0))
	if err != nil {
		return fmt.Errorf("invalid invite: %w", err)
	}
	var inv Invite
	if err := json.Unmarshal(raw, &inv); err != nil {
		return fmt.Errorf("invalid invite: %w", err)
	}
	var network keywire.NetworkID
	var remote keywire.Key
	secret, err := fromHex(inv.Secret, 32)
	if err == nil {
		err = decodeInto(network[:], inv.Network)
	}
	if err == nil {
		err = decodeInto(remote[:], inv.Key)
	}
	if err != nil {
		return fmt.Errorf("invalid invite: %w", err)
	}

	kp, err := keywire.GenerateKeypair()
	if err != nil {
		return err
	}
	roster, err := keywire.OpenRoster(network, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		return err
	}
	n, err := keywire.New(keywire.Config{App: app, Network: network, Keypair: kp, Roster: roster, Limits: keywire.DefaultLimits()})
	if err != nil {
		return err
	}
	defer func() { _ = n.Close() }()

	req := keywire.PairRequest{Kind: keywire.PairDevice, Name: *name}
	show := func(code string) { fmt.Printf("Code: %s. Confirm it on the host.\n", code) }
	fmt.Printf("Joining %s...\n", inv.URL)
	// Pairing leaves this Network admitted, and connected to the host.
	_, err = n.Pair(ctx, inv.URL, remote, secret, req, show)
	// A direct attempt that fails before the host answers goes through the
	// relay instead, if the invite names one.
	if err != nil && inv.Relay != "" {
		var node keywire.NodeID
		if err := decodeInto(node[:], inv.Node); err != nil {
			return fmt.Errorf("invalid invite: %w", err)
		}
		fmt.Printf("No direct path (%v); joining through %s...\n", err, inv.Relay)
		_, err = n.PairRelay(ctx, inv.Relay, node, remote, secret, req, show)
	}
	if err != nil {
		return err
	}
	fmt.Println("Joined. Type a line to send it.")

	st, err := n.OpenStream(ctx, remote)
	if err != nil {
		return err
	}
	go func() {
		printLines(st)
		fmt.Println("The host left.")
		os.Exit(0)
	}()
	for line := range stdinLines() {
		if _, err := io.WriteString(st, line+"\n"); err != nil {
			return err
		}
	}
	return st.CloseWrite()
}

// room is every joined device's stream, to which the host's lines go.
type room struct {
	mu      sync.Mutex
	streams map[*keywire.Stream]string
}

func newRoom() *room { return &room{streams: map[*keywire.Stream]string{}} }

// serve takes the stream a joined device opens, and passes on what it says.
func (r *room) serve(st *keywire.Stream, path keywire.Path) {
	defer func() { _ = st.Close() }()
	name := st.Peer().Name
	r.mu.Lock()
	r.streams[st] = name
	r.mu.Unlock()
	fmt.Printf("* %s joined (%s)\n", name, pathOf(path))
	sc := bufio.NewScanner(st)
	sc.Buffer(make([]byte, 0, maxLine), maxLine)
	for sc.Scan() {
		fmt.Printf("%s: %s\n", name, sc.Text())
		r.say(name, sc.Text(), st)
	}
	r.mu.Lock()
	delete(r.streams, st)
	r.mu.Unlock()
	fmt.Printf("* %s left\n", name)
}

// say sends a line from name to every device but the ones in except.
func (r *room) say(name, line string, except ...*keywire.Stream) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for st := range r.streams {
		if len(except) > 0 && st == except[0] {
			continue
		}
		_, _ = fmt.Fprintf(st, "%s: %s\n", name, line)
	}
}

func pathOf(p keywire.Path) string {
	if p.Kind == "direct" {
		return "direct"
	}
	return "through a relay"
}

// printLines prints the lines the stream carries until it ends.
func printLines(st io.Reader) {
	sc := bufio.NewScanner(st)
	sc.Buffer(make([]byte, 0, maxLine), maxLine)
	for sc.Scan() {
		fmt.Println(sc.Text())
	}
}

// stdinLines reads standard input a line at a time; the channel closes at
// its end.
func stdinLines() <-chan string {
	out := make(chan string)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 0, maxLine), maxLine)
		for sc.Scan() {
			out <- sc.Text()
		}
	}()
	return out
}

// guessURL is ws:// at the address this machine's outgoing traffic would
// leave from, which the LAN reaches; no packet is sent to find it.
func guessURL(port int) string {
	ip := "127.0.0.1"
	if c, err := net.Dial("udp", "192.0.2.1:9"); err == nil {
		ip = c.LocalAddr().(*net.UDPAddr).IP.String()
		_ = c.Close()
	}
	return fmt.Sprintf("ws://%s/", net.JoinHostPort(ip, fmt.Sprint(port)))
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func fromHex(s string, size int) ([]byte, error) {
	b := make([]byte, size)
	return b, decodeInto(b, s)
}

// decodeInto decodes hex s into dst, which it must fill exactly.
func decodeInto(dst []byte, s string) error {
	b, err := hex.DecodeString(s)
	if err != nil {
		return err
	}
	if len(b) != len(dst) {
		return errors.New("wrong length")
	}
	copy(dst, b)
	return nil
}

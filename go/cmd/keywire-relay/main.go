package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/discovery"
)

type stringFlags []string

func (s *stringFlags) String() string         { return fmt.Sprint([]string(*s)) }
func (s *stringFlags) Set(value string) error { *s = append(*s, value); return nil }

func runRelay(args []string) error {
	fl := flag.NewFlagSet("relay", flag.ContinueOnError)
	listen := fl.String("listen", ":8443", "address to serve the relay on")
	cert := fl.String("tls-cert", "", "PEM certificate chain")
	key := fl.String("tls-key", "", "PEM private key")
	keyFile := fl.String("key-file", "", "persist the relay's Noise key in this file")
	stunAddr := fl.String("stun", fmt.Sprintf(":%d", keywire.STUNPort), "UDP address to answer STUN on, at the relay's host and this port as devices expect; empty for none")
	var networks, origins, proxies stringFlags
	fl.Var(&networks, "network", "admit only this network id (repeatable, hex)")
	page := fl.String("page", "", "with -discovery, the http(s) pairing page")
	discover := fl.Bool("discovery", false, "serve discovery: reach codes and nearby listing (spec/discovery.md)")
	fl.Var(&origins, "origin", "with -discovery, an origin of the application's pages whose scripts may read answers (repeatable)")
	ipHeader := fl.String("client-ip-header", "", "with -discovery, the header trusted proxies give the client address in")
	fl.Var(&proxies, "trusted-proxy", "with -client-ip-header, a proxy's address or prefix (repeatable)")
	sameNetwork := fl.String("same-network", "address", "with -discovery, which clients are on one network: address, address-or-ipv6-64, or private")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New("relay takes no positional arguments")
	}
	if (*cert == "") != (*key == "") {
		return errors.New("TLS certificate and key must be set together")
	}
	cfg := keywire.RelayConfig{Log: slog.Default()}
	for _, raw := range networks {
		b, err := hex.DecodeString(raw)
		if err != nil || len(b) != 32 || hex.EncodeToString(b) != raw {
			return errors.New("network must be a 32-byte id in lowercase hex")
		}
		if slices.Contains(cfg.Networks, keywire.NetworkID(b)) {
			return errors.New("network given twice")
		}
		cfg.Networks = append(cfg.Networks, keywire.NetworkID(b))
	}
	if *keyFile != "" {
		var err error
		cfg.Keypair, err = relayKey(*keyFile)
		if err != nil {
			return err
		}
	}
	var finder *discovery.Relay
	if *discover {
		var err error
		finder, err = discoveryOf(origins, *ipHeader, proxies, *sameNetwork, *page)
		if err != nil {
			return err
		}
		cfg.ClientAddr = finder.ClientAddr
		cfg.Services = map[byte]keywire.RelayService{keywire.DiscoveryService: finder}
	} else if *page != "" || len(origins) != 0 || *ipHeader != "" || len(proxies) != 0 || *sameNetwork != "address" {
		return errors.New("-page, -origin, -client-ip-header, -trusted-proxy and -same-network need -discovery")
	}
	relay, err := keywire.NewRelay(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = relay.Close() }()
	stunErr := make(chan error, 1)
	if *stunAddr != "" {
		stunConn, err := net.ListenPacket("udp", *stunAddr)
		if err != nil {
			return err
		}
		defer func() { _ = stunConn.Close() }()
		go func() { stunErr <- keywire.ServeSTUN(stunConn) }()
	}
	server := &http.Server{Addr: *listen, Handler: relayHandler(relay, finder), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() {
		if *cert != "" {
			done <- server.ListenAndServeTLS(*cert, *key)
		} else {
			done <- server.ListenAndServe()
		}
	}()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case err := <-stunErr:
		return err
	case <-ctx.Done():
	}
	_ = relay.Close()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return server.Shutdown(shutdown)
}

// relayHandler serves the relay on every path but its health check and,
// with discovery, /nearby and /reach.
func relayHandler(relay *keywire.Relay, finder *discovery.Relay) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { relayHealth(w, relay) })
	if finder != nil {
		mux.Handle("/nearby", finder.Handler())
		mux.Handle("/reach", finder.Handler())
	}
	mux.Handle("/", relay)
	return mux
}

// discoveryOf makes the discovery module the flags describe.
func discoveryOf(origins []string, header string, proxies []string, same, page string) (*discovery.Relay, error) {
	opts := discovery.Options{Origins: origins, ClientIPHeader: header, Page: page}
	for _, raw := range proxies {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			a, aerr := netip.ParseAddr(raw)
			if aerr != nil {
				return nil, fmt.Errorf("trusted proxy %q is not an address or prefix", raw)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		opts.TrustedProxies = append(opts.TrustedProxies, p)
	}
	switch same {
	case "address":
		opts.SameNetwork = discovery.SameAddress
	case "address-or-ipv6-64":
		opts.SameNetwork = discovery.SameAddressOrIPv6Prefix64
	case "private":
		opts.SameNetwork = discovery.PrivateNetworks
	default:
		return nil, fmt.Errorf("unknown -same-network %q", same)
	}
	return discovery.New(opts)
}

// relayHealth reports liveness without naming any Network or Node.
func relayHealth(w http.ResponseWriter, relay *keywire.Relay) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		OK       bool   `json:"ok"`
		Version  string `json:"version"`
		Sessions int    `json:"sessions"`
	}{true, buildVersion(), relay.Sessions()})
}

func relayKey(path string) (keywire.Keypair, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		kp, err := keywire.GenerateKeypair()
		if err != nil {
			return kp, err
		}
		b, err := json.Marshal(kp)
		if err != nil {
			return kp, err
		}
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return kp, err
		}
		_, err = out.Write(b)
		closeErr := out.Close()
		if err == nil {
			err = closeErr
		}
		return kp, err
	}
	if err != nil {
		return keywire.Keypair{}, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return keywire.Keypair{}, err
	}
	if len(b) > 4096 {
		return keywire.Keypair{}, errors.New("relay key file is too large")
	}
	var kp keywire.Keypair
	if err := json.Unmarshal(b, &kp); err != nil {
		return kp, fmt.Errorf("invalid relay key file: %w", err)
	}
	// The file is read only in the form written: JSON's decoder would take
	// keys in any case, short arrays and unknown keys.
	if written, err := json.Marshal(kp); err != nil || !bytes.Equal(written, b) {
		return keywire.Keypair{}, errors.New("invalid relay key file: not in the form keywire-relay writes")
	}
	if kp == (keywire.Keypair{}) {
		return kp, errors.New("empty relay key file")
	}
	return kp, nil
}

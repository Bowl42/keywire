//go:build keywire_interop

// Command rtc_network exercises WebRTC signalling between real Networks.
package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	keywire "github.com/Bowl42/keywire/go"
)

func pair(value byte) (keywire.Keypair, error) {
	var raw [32]byte
	for i := range raw {
		raw[i] = value
	}
	k, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return keywire.Keypair{}, err
	}
	var public keywire.Key
	copy(public[:], k.PublicKey().Bytes())
	return keywire.Keypair{Private: raw, Public: public}, nil
}
func run() error {
	if len(os.Args) != 2 {
		return errors.New("missing mode")
	}
	var seed [32]byte
	for i := range seed {
		seed[i] = 9
	}
	signer := keywire.NewSigner(seed)
	id := keywire.GenesisNetwork(signer.Public())
	owner, err := pair(1)
	if err != nil {
		return err
	}
	member, err := pair(2)
	if err != nil {
		return err
	}
	roster, err := keywire.OpenRoster(id, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		return err
	}
	if err = roster.Grant(signer, keywire.Grant{Kind: keywire.GrantOwnerAdd, Noise: owner.Public, Signing: signer.Public(), Name: "owner"}); err != nil {
		return err
	}
	if err = roster.Grant(signer, keywire.Grant{Kind: keywire.GrantMember, Noise: member.Public, Name: "member", Expires: time.Now().Add(time.Hour)}); err != nil {
		return err
	}
	network, err := keywire.New(keywire.Config{App: "example.test", Network: id, Keypair: owner, Roster: roster, Passive: true})
	if err != nil {
		return err
	}
	defer network.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{Handler: network, ReadHeaderTimeout: 5 * time.Second}
	defer server.Close()
	go server.Serve(listener)
	records := roster.Records()
	encoded := make([]string, 0, len(records))
	for _, record := range records {
		encoded = append(encoded, hex.EncodeToString(record))
	}
	out := json.NewEncoder(os.Stdout)
	if err = out.Encode(map[string]any{"network": hex.EncodeToString(id[:]), "records": encoded, "address": listener.Addr().String()}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	go func() {
		stream, err := network.AcceptStream(ctx)
		if err != nil {
			return
		}
		defer stream.Close()
		_, _ = io.Copy(stream, stream)
		_ = stream.CloseWrite()
	}()
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 256), 1024)
	for input.Scan() {
		cmd := strings.TrimSpace(input.Text())
		switch cmd {
		case "upgrade":
			err = network.InteropRTCUpgrade(ctx, member.Public)
			if err != nil {
				if e := out.Encode(map[string]any{"error": err.Error()}); e != nil {
					return e
				}
				continue
			}
			if err = out.Encode(map[string]any{"rtc": network.InteropPrimaryRTC(member.Public)}); err != nil {
				return err
			}
		case "status":
			if err = out.Encode(map[string]any{"rtc": network.InteropPrimaryRTC(member.Public)}); err != nil {
				return err
			}
		case "quit":
			return nil
		default:
			return fmt.Errorf("unknown command %q", cmd)
		}
	}
	return input.Err()
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

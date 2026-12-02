// Command connection is a Go dialer the interoperability tests of other implementations start.
package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	keywire "github.com/Bowl42/keywire/go"
)

func keypair(value byte) (keywire.Keypair, error) {
	var raw [32]byte
	for i := range raw {
		raw[i] = value
	}
	private, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return keywire.Keypair{}, err
	}
	var public keywire.Key
	copy(public[:], private.PublicKey().Bytes())
	return keywire.Keypair{Private: raw, Public: public}, nil
}

func run() error {
	var seed [32]byte
	for i := range seed {
		seed[i] = 9
	}
	signer := keywire.NewSigner(seed)
	id := keywire.GenesisNetwork(signer.Public())
	owner, err := keypair(1)
	if err != nil {
		return err
	}
	member, err := keypair(2)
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
	served := make(chan error, 2)
	serve := func(conn *keywire.Conn, stream *keywire.Stream) {
		_, _, admitted := conn.Admitted()
		if !admitted {
			select {
			case served <- fmt.Errorf("extension peer not admitted"):
			default:
			}
			return
		}
		var message [5]byte
		_, err := io.ReadFull(stream, message[:])
		if err == nil {
			_, err = stream.Write(message[:])
		}
		if err == nil {
			err = stream.CloseWrite()
		}
		select {
		case served <- err:
		default:
		}
	}
	extensions := []keywire.Extension{{Service: 16, Serve: serve}, {Service: 255, Serve: serve}}
	network, err := keywire.New(keywire.Config{App: "example.test", Network: id, Keypair: member, Roster: roster, Passive: true, Compression: keywire.CompressForce, Extensions: extensions})
	if err != nil {
		return err
	}
	defer func() { _ = network.Close() }()
	{
		records := roster.Records()
		encoded := make([]string, 0, len(records))
		for _, record := range records {
			encoded = append(encoded, hex.EncodeToString(record))
		}
		if err = json.NewEncoder(os.Stdout).Encode(map[string]any{"address": "", "network": hex.EncodeToString(id[:]), "owner": hex.EncodeToString(owner.Public[:]), "records": encoded}); err != nil {
			return err
		}
		reader := bufio.NewReaderSize(os.Stdin, 256)
		address, err := reader.ReadSlice('\n')
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err = network.Connect(ctx, "ws://"+strings.TrimSpace(string(address))+"/", owner.Public); err != nil {
			return err
		}
		for i, message := range []string{"plain", "zip!!"} {
			var opts []keywire.StreamOption
			if i == 1 {
				opts = append(opts, keywire.WithCompression())
			}
			stream, err := network.OpenStream(ctx, owner.Public, opts...)
			if err != nil {
				return err
			}
			if _, err = stream.Write([]byte(message)); err != nil {
				return err
			}
			if err = stream.CloseWrite(); err != nil {
				return err
			}
			var echo [5]byte
			if _, err = io.ReadFull(stream, echo[:]); err != nil {
				return err
			}
			if string(echo[:]) != message {
				return fmt.Errorf("unexpected echo")
			}
		}
		for i, service := range []byte{16, 255} {
			var opts []keywire.StreamOption
			if i == 1 {
				opts = append(opts, keywire.WithCompression())
			}
			stream, err := network.OpenExtensionStream(ctx, owner.Public, service, opts...)
			if err != nil {
				return err
			}
			if _, err = stream.Write([]byte("extra")); err != nil {
				return err
			}
			if err = stream.CloseWrite(); err != nil {
				return err
			}
			var echo [5]byte
			if _, err = io.ReadFull(stream, echo[:]); err != nil {
				return err
			}
			if string(echo[:]) != "extra" {
				return fmt.Errorf("unexpected extension echo")
			}
		}
		return nil
	}

}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

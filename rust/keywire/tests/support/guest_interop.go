// Command guest_interop exercises a Rust guest-serving node with the Go client.
package main

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	keywire "github.com/Bowl42/keywire/go"
)

func main() {
	if len(os.Args) != 5 && len(os.Args) != 6 {
		panic("expected endpoint, network, node and share")
	}
	network, err := hex.DecodeString(os.Args[2])
	if err != nil || len(network) != 32 {
		panic("network")
	}
	node, err := hex.DecodeString(os.Args[3])
	if err != nil || len(node) != 32 {
		panic("node")
	}
	share, err := hex.DecodeString(os.Args[4])
	if err != nil {
		panic(err)
	}
	var key keywire.Keypair
	for i := range key.Private {
		key.Private[i] = 2
	}
	private, err := ecdh.X25519().NewPrivateKey(key.Private[:])
	if err != nil {
		panic(err)
	}
	copy(key.Public[:], private.PublicKey().Bytes())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var conn *keywire.Conn
	if len(os.Args) == 6 && os.Args[5] == "relay" {
		conn, err = keywire.DialAnonymousRelay(ctx, "example.test", os.Args[1], keywire.NetworkID(network), keywire.Key(node), key, share, nil)
	} else {
		conn, err = keywire.DialAnonymous(ctx, "example.test", os.Args[1], keywire.NetworkID(network), keywire.Key(node), key, share)
	}
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	stream, err := conn.OpenStream(ctx)
	if err != nil {
		panic(err)
	}
	if _, err = stream.Write([]byte("hello")); err != nil {
		panic(err)
	}
	if err = stream.CloseWrite(); err != nil {
		panic(err)
	}
	reply, err := io.ReadAll(stream)
	if err != nil || string(reply) != "hello" {
		panic("unexpected reply")
	}
	extension, err := conn.OpenExtensionStream(ctx, 17)
	if err != nil {
		panic(err)
	}
	if _, err = extension.Write([]byte("guest")); err != nil {
		panic(err)
	}
	if err = extension.CloseWrite(); err != nil {
		panic(err)
	}
	reply, err = io.ReadAll(extension)
	if err != nil || string(reply) != "guest" {
		panic("unexpected extension reply")
	}
	fmt.Println("ok")
}

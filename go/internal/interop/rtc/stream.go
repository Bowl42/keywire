//go:build keywire_interop

package main

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/pion/webrtc/v4"
)

func testKey(value byte) (keywire.Keypair, error) {
	var private [32]byte
	for i := range private {
		private[i] = value
	}
	k, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return keywire.Keypair{}, err
	}
	var public keywire.Key
	copy(public[:], k.PublicKey().Bytes())
	return keywire.Keypair{Private: private, Public: public}, nil
}
func init() { prepareStream = prepare }
func prepare(role string) (func(context.Context, *webrtc.PeerConnection, *webrtc.DataChannel) error, error) {
	var seed [32]byte
	for i := range seed {
		seed[i] = 9
	}
	signer := keywire.NewSigner(seed)
	id := keywire.GenesisNetwork(signer.Public())
	owner, err := testKey(1)
	if err != nil {
		return nil, err
	}
	member, err := testKey(2)
	if err != nil {
		return nil, err
	}
	roster, err := keywire.OpenRoster(id, keywire.MemoryRosterStore(), time.Now)
	if err != nil {
		return nil, err
	}
	if err = roster.Grant(signer, keywire.Grant{Kind: keywire.GrantOwnerAdd, Noise: owner.Public, Signing: signer.Public(), Name: "owner"}); err != nil {
		return nil, err
	}
	if err = roster.Grant(signer, keywire.Grant{Kind: keywire.GrantMember, Noise: member.Public, Name: "member", Expires: time.Now().Add(time.Hour)}); err != nil {
		return nil, err
	}
	local, remote := owner, member.Public
	if role == "stream-offer" {
		local, remote = member, owner.Public
	}
	network, err := keywire.New(keywire.Config{App: "example.test", Network: id, Keypair: local, Roster: roster, Passive: true})
	if err != nil {
		return nil, err
	}
	records := roster.Records()
	encoded := make([]string, 0, len(records))
	for _, record := range records {
		encoded = append(encoded, hex.EncodeToString(record))
	}
	if err = json.NewEncoder(os.Stdout).Encode(map[string]any{"network": hex.EncodeToString(id[:]), "records": encoded}); err != nil {
		return nil, err
	}
	return func(ctx context.Context, pc *webrtc.PeerConnection, dc *webrtc.DataChannel) error {
		defer network.Close()
		raw, err := dc.Detach()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		_, err = network.InteropRTC(ctx, pc, raw, role == "stream-offer", remote)
		if err != nil {
			return err
		}
		stream, err := network.AcceptStream(ctx)
		if err != nil {
			return err
		}
		_, err = io.Copy(stream, stream)
		if err != nil {
			return err
		}
		if err := stream.CloseWrite(); err != nil {
			return err
		}
		var ack [1]byte
		_, err = io.ReadFull(os.Stdin, ack[:])
		return err
	}, nil
}

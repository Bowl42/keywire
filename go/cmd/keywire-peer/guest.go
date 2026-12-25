package main

import (
	"context"
	"encoding/hex"
	"io"
	"log"
	"time"

	"github.com/openvandra/keywire/go"
)

// echoShare is the one share the forward target admits guests with.
var echoShare = [16]byte{0x65, 0x63, 0x68, 0x6f}

// echoGuests admits the holders of echoShare and redeems no invite.
type echoGuests struct{}

func (echoGuests) Admit(share [16]byte, _ keywire.Grantee) ([]byte, time.Time, bool) {
	return []byte("echo"), time.Time{}, share == echoShare
}

func (echoGuests) Accept(context.Context, keywire.AcceptRequest) ([]byte, error) {
	return nil, keywire.ErrRefused
}

// anonymousShare signs echoShare for the anonymous guest whose key is hex
// key, as n.
func anonymousShare(n *keywire.Network, key string) string {
	b, err := hex.DecodeString(key)
	if err != nil || len(b) != 32 {
		log.Fatal("-guest must be a 32-byte hex key")
	}
	token, err := n.SignShare(echoShare, keywire.Grantee{ID: [32]byte(b), Anonymous: true}, []byte("echo"), time.Time{})
	if err != nil {
		log.Fatal(err)
	}
	return hex.EncodeToString(token)
}

// guestEchoService is the extension service the forward target serves
// guests on.
const guestEchoService = 17

// guestEcho is the forward target's extension that serves guests: it
// answers a stream with the guest's grant, ": " and what the stream
// brought, and opens a stream to each guest connection, on which it writes
// "hello guest" and closes it.
func guestEcho() keywire.Extension {
	return keywire.Extension{
		Service: guestEchoService,
		Guests:  true,
		Serve: func(_ *keywire.Conn, st *keywire.Stream) {
			defer func() { _ = st.Close() }()
			p := st.Peer()
			if p.Guest == nil {
				st.Reset(keywire.CodeCancel)
				return
			}
			_ = st.SetDeadline(time.Now().Add(10 * time.Second))
			b, err := io.ReadAll(io.LimitReader(st, 1<<16))
			if err != nil {
				st.Reset(keywire.CodeCancel)
				return
			}
			_, _ = st.Write(append(append(p.Guest.Grant, ": "...), b...))
		},
		Connected: func(c *keywire.Conn, _ bool) {
			if c.Peer().Guest == nil {
				return
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				st, err := c.OpenExtensionStream(ctx, guestEchoService)
				if err != nil {
					return
				}
				_, _ = st.Write([]byte("hello guest"))
				_ = st.Close()
			}()
		},
	}
}

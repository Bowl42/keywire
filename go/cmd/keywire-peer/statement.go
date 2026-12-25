package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// statementService is the extension service at which the main Node
// verifies a statement a device sends it against its roster.
const statementService = 18

// statementPurpose is the purpose of the interop statements.
const statementPurpose = "interop.check"

// statementCheck answers each statement a device writes, up to its end,
// with "ok <role> <key>" for the device that signed it, or "error <code>".
func statementCheck(r *keywire.Roster) keywire.Extension {
	return keywire.Extension{
		Service: statementService,
		Serve: func(_ *keywire.Conn, st *keywire.Stream) {
			defer func() { _ = st.Close() }()
			_ = st.SetDeadline(time.Now().Add(10 * time.Second))
			b, err := io.ReadAll(io.LimitReader(st, keywire.MaxStatementSize+1))
			if err != nil {
				st.Reset(keywire.CodeCancel)
				return
			}
			_, _ = st.Write([]byte(checkStatement(r, b)))
		},
	}
}

func checkStatement(r *keywire.Roster, b []byte) string {
	st, err := keywire.ParseStatement(b)
	if err == nil {
		var peer keywire.Peer
		if peer, err = r.VerifyStatement(st, statementPurpose); err == nil {
			return fmt.Sprintf("ok %d %s", peer.Role, peer.Key)
		}
	}
	if se, ok := err.(*keywire.StatementError); ok {
		return "error " + se.Code
	}
	return "error " + err.Error()
}

// ownerStatement is a statement the main Node's owner signs, and the proof
// of its signer, for a device to verify both ways.
func ownerStatement(r *keywire.Roster, signer keywire.Signer, network keywire.NetworkID) (statement, proof string) {
	st, err := keywire.SignStatement(signer, network, statementPurpose, []byte("signed in Go"))
	if err != nil {
		log.Fatal(err)
	}
	records := r.SignerProof(signer.Public())
	if records == nil {
		log.Fatal("no proof of the owner")
	}
	parts := make([]string, len(records))
	for i, rec := range records {
		parts[i] = hex.EncodeToString(rec)
	}
	b, err := st.Bytes()
	if err != nil {
		log.Fatal(err)
	}
	return hex.EncodeToString(b), strings.Join(parts, ",")
}

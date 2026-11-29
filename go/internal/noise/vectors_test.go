package noise

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/curve25519"
)

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d, err := hex.DecodeString(s)
	*h = d
	return err
}

type vector struct {
	ProtocolName     string     `json:"protocol_name"`
	InitPrologue     hexBytes   `json:"init_prologue"`
	InitPSKs         []hexBytes `json:"init_psks"`
	InitStatic       hexBytes   `json:"init_static"`
	InitEphemeral    hexBytes   `json:"init_ephemeral"`
	InitRemoteStatic hexBytes   `json:"init_remote_static"`
	RespPrologue     hexBytes   `json:"resp_prologue"`
	RespPSKs         []hexBytes `json:"resp_psks"`
	RespStatic       hexBytes   `json:"resp_static"`
	RespEphemeral    hexBytes   `json:"resp_ephemeral"`
	HandshakeHash    hexBytes   `json:"handshake_hash"`
	Messages         []struct {
		Payload    hexBytes `json:"payload"`
		Ciphertext hexBytes `json:"ciphertext"`
	} `json:"messages"`
}

var patterns = map[string]Pattern{
	"Noise_IK_25519_AESGCM_SHA256":     IK,
	"Noise_XXpsk3_25519_AESGCM_SHA256": XXpsk3,
}

func loadVectors(t *testing.T) []vector {
	t.Helper()
	b, err := os.ReadFile("../../../testdata/vectors/noise/cacophony.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Vectors []vector }
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) != len(patterns) {
		t.Fatalf("got %d vectors, want %d", len(f.Vectors), len(patterns))
	}
	return f.Vectors
}

func keypair(t *testing.T, private []byte) Keypair {
	t.Helper()
	pub, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return Keypair{Private: private, Public: pub}
}

func first(psks []hexBytes) []byte {
	if len(psks) == 0 {
		return nil
	}
	return psks[0]
}

func TestVectors(t *testing.T) {
	for _, v := range loadVectors(t) {
		t.Run(v.ProtocolName, func(t *testing.T) {
			init, err := New(Config{
				Pattern: patterns[v.ProtocolName], Initiator: true, Prologue: v.InitPrologue,
				Static: keypair(t, v.InitStatic), RemoteStatic: v.InitRemoteStatic,
				PSK: first(v.InitPSKs), Random: bytes.NewReader(v.InitEphemeral),
			})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := New(Config{
				Pattern: patterns[v.ProtocolName], Prologue: v.RespPrologue,
				Static: keypair(t, v.RespStatic), PSK: first(v.RespPSKs),
				Random: bytes.NewReader(v.RespEphemeral),
			})
			if err != nil {
				t.Fatal(err)
			}

			i := 0
			for ; !init.Done(); i++ {
				w, r := init, resp
				if i%2 == 1 {
					w, r = resp, init
				}
				m := v.Messages[i]
				ct, err := w.WriteMessage(m.Payload)
				if err != nil {
					t.Fatalf("message %d write: %v", i, err)
				}
				if !bytes.Equal(ct, m.Ciphertext) {
					t.Fatalf("message %d ciphertext mismatch", i)
				}
				pt, err := r.ReadMessage(ct)
				if err != nil || !bytes.Equal(pt, m.Payload) {
					t.Fatalf("message %d read: %v", i, err)
				}
			}
			if !resp.Done() {
				t.Fatal("responder not done")
			}
			if !bytes.Equal(init.Hash(), v.HandshakeHash) || !bytes.Equal(resp.Hash(), v.HandshakeHash) {
				t.Fatal("handshake hash mismatch")
			}
			if !bytes.Equal(resp.RemoteStatic(), keypair(t, v.InitStatic).Public) {
				t.Fatal("responder did not learn the initiator static key")
			}

			is, ir := init.Ciphers()
			rs, rr := resp.Ciphers()
			for ; i < len(v.Messages); i++ {
				enc, dec := is, rr
				if i%2 == 1 {
					enc, dec = rs, ir
				}
				m := v.Messages[i]
				ct, err := enc.Encrypt(nil, nil, m.Payload)
				if err != nil || !bytes.Equal(ct, m.Ciphertext) {
					t.Fatalf("transport message %d mismatch: %v", i, err)
				}
				pt, err := dec.Decrypt(nil, nil, ct)
				if err != nil || !bytes.Equal(pt, m.Payload) {
					t.Fatalf("transport message %d decrypt: %v", i, err)
				}
			}
		})
	}
}

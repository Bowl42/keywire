package roster

import "crypto/ed25519"

// SignBytes and VerifyBytes share the roster's key and signature rules with
// other domain-separated transport envelopes.
func SignBytes(private ed25519.PrivateKey, message []byte) ([]byte, error) {
	if len(private) != ed25519.PrivateKeySize || !validSigningKey([32]byte(private[32:])) {
		return nil, fail(CodeSignerKey)
	}
	return ed25519.Sign(private, message), nil
}

func VerifyBytes(key [32]byte, signature, message []byte) bool {
	return validSigningKey(key) && len(signature) == ed25519.SignatureSize &&
		lessLE([32]byte(signature[32:]), scalarOrder) && ed25519.Verify(key[:], message, signature)
}

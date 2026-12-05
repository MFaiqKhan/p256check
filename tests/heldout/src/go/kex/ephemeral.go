package kex

import (
	"crypto/ecdh"
	"crypto/rand"
)

// ephemeral returns a fresh key for one handshake. Legacy peers only know P-256.
func ephemeral(legacy bool) (*ecdh.PrivateKey, error) {
	if legacy {
		return ecdh.P256().GenerateKey(rand.Reader)
	}
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func shared(priv *ecdh.PrivateKey, peer []byte) ([]byte, error) {
	pub, err := priv.Curve().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

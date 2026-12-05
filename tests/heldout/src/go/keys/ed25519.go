package keys

import (
	"crypto/ed25519"
	"crypto/rand"
)

// TODO(ops): drop the RSA signer in cmd/legacy once every client is on v5.

type Identity struct {
	Public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func NewIdentity() (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{Public: pub, private: priv}, nil
}

func (id *Identity) Sign(msg []byte) []byte {
	return ed25519.Sign(id.private, msg)
}

func Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}

package device

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
)

var curve = elliptic.P384()

func GenerateDeviceKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(curve, rand.Reader)
}

func SignReport(k *ecdsa.PrivateKey, report []byte) ([]byte, error) {
	h := sha256.Sum256(report)
	return ecdsa.SignASN1(rand.Reader, k, h[:])
}

func VerifyReport(pub *ecdsa.PublicKey, report, sig []byte) bool {
	h := sha256.Sum256(report)
	return ecdsa.VerifyASN1(pub, h[:], sig)
}

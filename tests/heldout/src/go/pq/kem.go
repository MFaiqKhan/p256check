package pq

import "crypto/mlkem"

type Server struct {
	dk *mlkem.DecapsulationKey768
}

func NewServer() (*Server, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Server{dk: dk}, nil
}

func (s *Server) PublicKey() []byte {
	return s.dk.EncapsulationKey().Bytes()
}

func ClientEncapsulate(serverKey []byte) (shared, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(serverKey)
	if err != nil {
		return nil, nil, err
	}
	shared, ciphertext = ek.Encapsulate()
	return shared, ciphertext, nil
}

func (s *Server) Decapsulate(ciphertext []byte) ([]byte, error) {
	return s.dk.Decapsulate(ciphertext)
}

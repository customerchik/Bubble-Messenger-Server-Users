package ecdh

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
)

func GenerateKeys(clientPubKeyBytes []byte) ([]byte, []byte, error) {
	clientPublicKey, err := ecdh.P256().NewPublicKey(clientPubKeyBytes)
	if err != nil {
		return []byte{}, []byte{}, errors.New("Invalid public key")
	}

	serverPrivateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return []byte{}, []byte{}, errors.New("Failed to generate server key")
	}

	sharedSecret, err := serverPrivateKey.ECDH(clientPublicKey)
	if err != nil {
		return []byte{}, []byte{}, errors.New("Failed to compute secret")
	}

	serverPublicKey := serverPrivateKey.PublicKey().Bytes()

	return sharedSecret, serverPublicKey, nil
}

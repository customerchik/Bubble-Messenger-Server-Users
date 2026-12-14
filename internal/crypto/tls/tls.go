package tls

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"users/internal/crypto/tls/ecdh"
	"users/internal/crypto/tls/mlkem"
)

func ExchangeKeys(ctx context.Context, ECDHClientPublicKey, MLKEMCliuntPublicKey []byte) (sharedKey, ECDHServerPublicKey, MLKEMCipherText []byte, err error) {
	ECDHSharedSecret, ECDHServerPublicKey, err := ecdh.GenerateKeys(ECDHClientPublicKey)
	if err != nil {
		return
	}

	MLKEMSharedSecret, MLKEMCipherText, err := mlkem.GenerateKeyAndCipherText(ctx, MLKEMCliuntPublicKey)
	if err != nil {
		return
	}

	combinedKey := append(ECDHSharedSecret, MLKEMSharedSecret...)
	sharedKey, err = hkdf.Key(sha256.New, combinedKey, nil, "bubble-crypto-shared-key-mlkem-ecdh", 32)
	if err != nil {
		return
	}

	return
}

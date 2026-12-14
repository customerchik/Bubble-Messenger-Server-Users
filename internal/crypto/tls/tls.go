package tls

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"log/slog"
	"users/internal/crypto/tls/ecdh"
	"users/internal/crypto/tls/mlkem"
)

func ExchangeKeys(ctx context.Context, ECDHClientPublicKey, MLKEMCliuntPublicKey []byte) (sharedKey, MLKEMCipherText []byte, ECDHServerPublicKey []byte, err error) {
	ECDHSharedSecret, ECDHServerPublicKey, err := ecdh.GenerateKeys(ECDHClientPublicKey)
	if err != nil {
		slog.WarnContext(ctx, "TLS: Generate key", "ECDHClientPublicKey", ECDHClientPublicKey, "error", err)
		return
	}

	MLKEMSharedSecret, MLKEMCipherText, err := mlkem.GenerateKeyAndCipherText(ctx, MLKEMCliuntPublicKey)
	if err != nil {
		slog.WarnContext(ctx, "TLS: Generate key", "MLKEMPublicKey", MLKEMCliuntPublicKey, "error", err)
		return
	}

	combinedKey := append(ECDHSharedSecret, MLKEMSharedSecret...)
	sharedKey, err = hkdf.Key(sha256.New, combinedKey, nil, "bubble-crypto-shared-key-mlkem-ecdh", 32)
	if err != nil {
		slog.WarnContext(ctx, "TLS: Generate key", "key", sharedKey, "ECDHClientPublicKey", ECDHClientPublicKey, "MLKEMPublicKey", MLKEMCliuntPublicKey, "error", err)
		return
	}

	return
}

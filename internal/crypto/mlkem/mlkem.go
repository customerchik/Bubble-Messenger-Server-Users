package mlkem

import (
	"context"
	"crypto/mlkem"
	"log/slog"
)

func GenerateKeyAndCipherText(ctx context.Context, MLKEMPublicKey []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(MLKEMPublicKey)
	if err != nil {
		slog.WarnContext(ctx, "TLS: Generate key", "MLKEMPublicKey", MLKEMPublicKey, "error", err)
		return nil, nil, err
	}
	MLKEMSharedSecret, MLKEMCipherText := ek.Encapsulate()
	return MLKEMSharedSecret, MLKEMCipherText, nil
}

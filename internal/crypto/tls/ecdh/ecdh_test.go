package ecdh

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

func TestGenerateKeys(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		clientPrivateKey, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("failed to generate client key: %v", err)
		}

		clientPubKeyBytes := clientPrivateKey.PublicKey().Bytes()

		// 2. Вызываем тестируемую функцию
		sharedSecret, serverPubKeyBytes, err := GenerateKeys(clientPubKeyBytes)
		if err != nil {
			t.Fatalf("GenerateKeys returned error: %v", err)
		}

		if len(sharedSecret) == 0 {
			t.Fatal("shared secret is empty")
		}
		if len(serverPubKeyBytes) == 0 {
			t.Fatal("server public key is empty")
		}

		serverPublicKey, err := ecdh.P256().NewPublicKey(serverPubKeyBytes)
		if err != nil {
			t.Fatalf("invalid server public key: %v", err)
		}

		// 4. Вычисляем shared secret на стороне клиента
		clientSharedSecret, err := clientPrivateKey.ECDH(serverPublicKey)
		if err != nil {
			t.Fatalf("client ECDH failed: %v", err)
		}

		// 5. Сравниваем
		if !bytes.Equal(sharedSecret, clientSharedSecret) {
			t.Errorf("shared secrets do not match\nwant: %s\ngot:  %s", hex.EncodeToString(clientSharedSecret), hex.EncodeToString(sharedSecret))
		}
	})

	t.Run("invalid public key", func(t *testing.T) {
		_, _, err := GenerateKeys([]byte("not-a-valid-p256-public-key"))
		if err == nil {
			t.Fatal("expected error for invalid public key")
		}
		if err.Error() != "Invalid public key" {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("empty", func(t *testing.T) {
		_, _, err := GenerateKeys([]byte{})
		if err == nil {
			t.Fatal("expected error for empty input")
		}
	})
}

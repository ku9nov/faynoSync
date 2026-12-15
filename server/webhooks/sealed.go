package webhooks

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

const (
	EnvSecretsKey      = "SECRETS_ENCRYPTION_KEY"
	MinSecretsKeyBytes = 32
	sealedPrefix       = "v1:"
	sealedKeyInfo      = "faynoSync webhook secrets v1"
)

var (
	ErrSecretsKeyMissing = fmt.Errorf("%s is not set on the server; webhooks and the Slack bot need it to store their secrets", EnvSecretsKey)
	ErrSecretUnreadable  = fmt.Errorf("a stored secret cannot be decrypted with %s", EnvSecretsKey)
	errShortSecretsKey   = fmt.Errorf("%s must be at least %d bytes", EnvSecretsKey, MinSecretsKeyBytes)
)

// The key is read on every use, like JWT_SECRET, and stretched with HKDF so that any
// string of at least MinSecretsKeyBytes works and the AES key is used for nothing else.
func secretsCipher() (cipher.AEAD, error) {
	secret := viper.GetString(EnvSecretsKey)
	if secret == "" {
		return nil, ErrSecretsKeyMissing
	}
	if len(secret) < MinSecretsKeyBytes {
		return nil, errShortSecretsKey
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, sealedKeyInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealSecret encrypts value for one field of one record: aad names them, so a sealed value
// copied into another record or field does not open there. An empty value stays empty.
func sealSecret(value, aad string) (string, error) {
	if value == "" {
		return "", nil
	}
	aead, err := secretsCipher()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), []byte(aad))
	return sealedPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

func openSecret(sealed, aad string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	encoded, ok := strings.CutPrefix(sealed, sealedPrefix)
	if !ok {
		return "", ErrSecretUnreadable
	}
	aead, err := secretsCipher()
	if err != nil {
		return "", err
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil || len(raw) < aead.NonceSize() {
		return "", ErrSecretUnreadable
	}
	nonce, ciphertext := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return "", ErrSecretUnreadable
	}
	return string(plain), nil
}

// CheckSecretsKey fails like saving a secret would, before any other work is done for it.
func CheckSecretsKey() error {
	_, err := secretsCipher()
	return err
}

// IsSecretsConfigError tells a missing or short key, which the server operator fixes, from
// other failures.
func IsSecretsConfigError(err error) bool {
	return errors.Is(err, ErrSecretsKeyMissing) || errors.Is(err, errShortSecretsKey)
}

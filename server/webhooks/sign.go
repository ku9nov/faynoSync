package webhooks

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
)

const (
	SecretPrefix       = "whsec_"
	secretRandomLength = 32
	secretPrefixLength = 8

	HeaderEvent     = "X-FaynoSync-Event"
	HeaderDelivery  = "X-FaynoSync-Delivery"
	HeaderTimestamp = "X-FaynoSync-Timestamp"
	HeaderSignature = "X-FaynoSync-Signature"
)

// The secret is stored as is: signing needs it, unlike tokens that are only compared.
func GenerateSecret() (string, string, error) {
	randomBytes := make([]byte, secretRandomLength)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", "", fmt.Errorf("failed to generate webhook secret: %w", err)
	}
	randomHex := hex.EncodeToString(randomBytes)
	return SecretPrefix + randomHex, SecretPrefix + randomHex[:secretPrefixLength], nil
}

// Sign covers the timestamp as well as the body, so a captured request cannot be
// replayed later with a fresh timestamp.
func Sign(secret string, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

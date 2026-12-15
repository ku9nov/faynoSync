package webhooks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

const testSecretsKey = "test-secrets-encryption-key-0123456789"

func withSecretsKey(t *testing.T, key string) {
	t.Helper()
	previous := viper.GetString(EnvSecretsKey)
	viper.Set(EnvSecretsKey, key)
	t.Cleanup(func() { viper.Set(EnvSecretsKey, previous) })
}

// To verify: seal with a fixed nonce, or drop the aad from Seal/Open; the distinct-output or
// wrong-record assertion fails.
func TestSealSecretRoundTrip(t *testing.T) {
	withSecretsKey(t, testSecretsKey)
	const value = "https://discord.com/api/webhooks/1/token"

	sealed, err := sealSecret(value, "webhooks/a/url")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(sealed, sealedPrefix))
	assert.NotContains(t, sealed, "discord")

	again, err := sealSecret(value, "webhooks/a/url")
	require.NoError(t, err)
	assert.NotEqual(t, sealed, again, "every seal uses a fresh nonce")

	opened, err := openSecret(sealed, "webhooks/a/url")
	require.NoError(t, err)
	assert.Equal(t, value, opened)

	_, err = openSecret(sealed, "webhooks/b/url")
	assert.ErrorIs(t, err, ErrSecretUnreadable, "another record")
	_, err = openSecret(sealed, "webhooks/a/secret")
	assert.ErrorIs(t, err, ErrSecretUnreadable, "another field")

	withSecretsKey(t, strings.Repeat("x", MinSecretsKeyBytes))
	_, err = openSecret(sealed, "webhooks/a/url")
	assert.ErrorIs(t, err, ErrSecretUnreadable, "another key")
}

func TestOpenSecretRejectsWhatItDidNotSeal(t *testing.T) {
	withSecretsKey(t, testSecretsKey)
	sealed, err := sealSecret("whsec_abc", "aad")
	require.NoError(t, err)

	tampered := []byte(sealed)
	tampered[len(tampered)-2] ^= 'A' ^ 'B'
	for name, stored := range map[string]string{
		"plain text":      "https://hooks.slack.com/services/T/B/X",
		"bad base64":      sealedPrefix + "%%%",
		"shorter than iv": sealedPrefix + "AAAA",
		"tampered":        string(tampered),
	} {
		_, err := openSecret(stored, "aad")
		assert.ErrorIs(t, err, ErrSecretUnreadable, name)
	}
}

func TestSealSecretNeedsTheKey(t *testing.T) {
	withSecretsKey(t, "")
	_, err := sealSecret("whsec_abc", "aad")
	assert.ErrorIs(t, err, ErrSecretsKeyMissing)
	assert.True(t, IsSecretsConfigError(err))
	assert.ErrorIs(t, CheckSecretsKey(), ErrSecretsKeyMissing)

	sealed, err := sealSecret("", "aad")
	require.NoError(t, err, "an empty value needs no key")
	assert.Empty(t, sealed)
	opened, err := openSecret("", "aad")
	require.NoError(t, err)
	assert.Empty(t, opened)

	withSecretsKey(t, strings.Repeat("k", MinSecretsKeyBytes-1))
	_, err = sealSecret("whsec_abc", "aad")
	assert.True(t, IsSecretsConfigError(err), "a short key: %v", err)

	withSecretsKey(t, strings.Repeat("k", MinSecretsKeyBytes))
	assert.NoError(t, CheckSecretsKey())
}

// To verify: build webhookAAD without the id; opening under another id succeeds.
func TestWebhookSealOpen(t *testing.T) {
	withSecretsKey(t, testSecretsKey)
	hook := &Webhook{ID: primitive.NewObjectID(), URL: "https://example.com/hook", Secret: "whsec_abc"}
	require.NoError(t, hook.seal())
	assert.NotContains(t, hook.SealedURL, "example.com")
	assert.NotContains(t, hook.SealedSecret, "whsec_abc")

	stored := &Webhook{ID: hook.ID, SealedURL: hook.SealedURL, SealedSecret: hook.SealedSecret}
	stored.open()
	require.NoError(t, stored.openErr)
	assert.Equal(t, "https://example.com/hook", stored.URL)
	assert.Equal(t, "whsec_abc", stored.Secret)

	moved := &Webhook{ID: primitive.NewObjectID(), SealedURL: hook.SealedURL, SealedSecret: hook.SealedSecret}
	moved.open()
	assert.ErrorIs(t, moved.openErr, ErrSecretUnreadable)
	assert.Contains(t, moved.openErr.Error(), "enter the URL again")
	assert.Empty(t, moved.URL)
	assert.Equal(t, moved.openErr.Error(), moved.View().Problem)
	assert.Empty(t, stored.View().Problem)

	rotated := &Webhook{ID: hook.ID, SealedURL: hook.SealedURL, SealedSecret: "whsec_plain"}
	rotated.open()
	assert.ErrorIs(t, rotated.openErr, ErrSecretUnreadable)
	assert.Contains(t, rotated.openErr.Error(), "rotate the secret")

	withSecretsKey(t, "")
	unkeyed := &Webhook{ID: hook.ID, SealedURL: hook.SealedURL}
	unkeyed.open()
	assert.ErrorIs(t, unkeyed.openErr, ErrSecretsKeyMissing)
	assert.NotContains(t, unkeyed.openErr.Error(), "enter the URL again", "the operator sets the key; the owner has nothing to re-enter")

	bot := &Webhook{ID: hook.ID, Format: FormatSlackBot, Channel: "#releases"}
	require.NoError(t, bot.seal(), "a slack_bot webhook stores no secret")
	bot.open()
	assert.NoError(t, bot.openErr)
}

// To verify: drop the openErr check in attempt; the receiver gets a request to an empty URL
// or the missing-key case stops retrying.
func TestAttemptFailsWhenTheWebhookCannotBeOpened(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	s := &service{rdb: miniRedis(t), client: policy(true).newClient()}
	delivery := &Delivery{ID: primitive.NewObjectID(), Event: EventPing, Payload: `{}`}

	for _, format := range []string{FormatGeneric, FormatDiscord} {
		withSecretsKey(t, "")
		hook := &Webhook{ID: primitive.NewObjectID(), Format: format, URL: server.URL, SealedURL: sealedPrefix + "AAAA"}
		hook.open()
		hook.URL = server.URL
		result := s.attempt(context.Background(), hook, delivery)
		assert.False(t, result.success, format)
		assert.True(t, result.retryable, "%s: the delivery waits for the key", format)
		assert.Contains(t, result.log.Error, EnvSecretsKey)

		withSecretsKey(t, testSecretsKey)
		hook.open()
		hook.URL = server.URL
		result = s.attempt(context.Background(), hook, delivery)
		assert.False(t, result.success, format)
		assert.False(t, result.retryable, "%s: the key will not open it later either", format)
		assert.Contains(t, result.log.Error, "enter the URL again")
	}
	assert.Zero(t, requests.Load())
}

// To verify: return the token from Token without tokenErr, or sealSecret before the empty
// check in SaveSlackSettings; the matching assertion fails.
func TestSlackSettingsToken(t *testing.T) {
	withSecretsKey(t, testSecretsKey)
	sealed, err := sealSecret("xoxb-secret", slackTokenAAD("admin"))
	require.NoError(t, err)

	settings := &SlackSettings{Owner: "admin", SealedBotToken: sealed}
	settings.open()
	token, err := settings.Token()
	require.NoError(t, err)
	assert.Equal(t, "xoxb-secret", token)

	other := &SlackSettings{Owner: "other", SealedBotToken: sealed}
	other.open()
	_, err = other.Token()
	assert.ErrorIs(t, err, ErrSecretUnreadable, "a token copied to another admin")
	assert.Contains(t, err.Error(), "save the token again in Settings")
	assert.Equal(t, err.Error(), other.View().Problem)
	assert.True(t, other.View().Configured)
	assert.Empty(t, settings.View().Problem)

	withSecretsKey(t, "")
	settings.open()
	_, err = settings.Token()
	assert.True(t, IsSecretsConfigError(err), "%v", err)
}

package webhooks

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

const (
	envMessageTTL     = "WEBHOOKS_MESSAGE_TTL"
	defaultMessageTTL = 24 * time.Hour
	// As long as a delivery can hold the lock: an earlier expiry would let a second edit in
	// while the first one may still send its older render.
	messageLockTTL        = messageTimeout
	messageLockRetry      = 250 * time.Millisecond
	maxMessageLockRetries = int(messageLockTTL/messageLockRetry) + 1
	// Within the gap between messageTimeout and the delivery lease.
	messageLockReleaseTimeout = 5 * time.Second
	// messageTimeout bounds one card delivery, the lock wait included, and stays under the
	// delivery lease: past the lease another worker would send the same delivery again.
	messageTimeout = 45 * time.Second
)

// messageState points at a message a webhook posted: Slack {channel, ts}, Discord {message_id}.
// Target is the channel the Slack bot webhook was set to: Slack answers with the channel ID,
// which does not tell whether the webhook moved to another channel since.
type messageState struct {
	Channel   string `json:"channel,omitempty"`
	TS        string `json:"ts,omitempty"`
	MessageID string `json:"message_id,omitempty"`
	Target    string `json:"target,omitempty"`
}

// errMessageGone means the receiver no longer has the message, usually because a person deleted it.
var errMessageGone = errors.New("message no longer exists")

type messenger interface {
	post(ctx context.Context, msg message) (messageState, error)
	update(ctx context.Context, state messageState, msg message) error
	complete(state messageState) bool
	statusCode() int
}

func getMessageTTL() time.Duration {
	rawTTL := strings.TrimSpace(viper.GetString(envMessageTTL))
	if rawTTL == "" {
		return defaultMessageTTL
	}

	ttl, err := time.ParseDuration(rawTTL)
	if err != nil || ttl <= 0 {
		logrus.Warnf("Invalid WEBHOOKS_MESSAGE_TTL value %q, falling back to %s", rawTTL, defaultMessageTTL)
		return defaultMessageTTL
	}

	return ttl
}

// Keyed by webhook, not by owner or app name: two tenants can never share a key.
func buildMessageStateKey(webhookID, versionID primitive.ObjectID) string {
	parts := []string{webhookID.Hex(), versionID.Hex()}
	encodedParts := make([]string, len(parts))
	for i, part := range parts {
		encodedParts[i] = base64.RawURLEncoding.EncodeToString([]byte(part))
	}

	return "webhook_message:" + strings.Join(encodedParts, ":")
}

func hasMessageState(ctx context.Context, rdb *redis.Client, stateKey string) (bool, error) {
	count, err := rdb.Exists(ctx, stateKey).Result()
	return count > 0, err
}

// hasMessageOrPost is true also while a delivery holds the lock: its post may still be on the way.
func hasMessageOrPost(ctx context.Context, rdb *redis.Client, stateKey string) (bool, error) {
	count, err := rdb.Exists(ctx, stateKey, stateKey+":lock").Result()
	return count > 0, err
}

func dropMessageState(ctx context.Context, rdb *redis.Client, stateKey string) error {
	if err := rdb.Del(ctx, stateKey).Err(); err != nil {
		return fmt.Errorf("failed to delete webhook message state for key %s: %w", stateKey, err)
	}
	return nil
}

// renderFunc builds the message under the key's lock, so it reads the version no earlier than
// the edit before it.
type renderFunc func(ctx context.Context) (message, error)

var releaseLock = redis.NewScript(`if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) end return 0`)

// withMessageLock runs fn while holding the key's lock, on any replica. Every edit of a message
// runs under it: two edits that each read the version and then send could otherwise land in the
// opposite order and leave the older state on screen.
func withMessageLock(ctx context.Context, rdb *redis.Client, stateKey string, fn func() error) error {
	lockKey := stateKey + ":lock"
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	owner := hex.EncodeToString(token)

	for attempt := 0; attempt < maxMessageLockRetries; attempt++ {
		locked, err := rdb.SetNX(ctx, lockKey, owner, messageLockTTL).Result()
		if err != nil {
			return err
		}
		if locked {
			// Only this holder's lock is removed: past its TTL the key may belong to another delivery.
			defer func() {
				// Not the attempt's context, which may be done by now; the TTL clears a lock this misses.
				releaseCtx, cancel := context.WithTimeout(context.Background(), messageLockReleaseTimeout)
				defer cancel()
				if err := releaseLock.Run(releaseCtx, rdb, []string{lockKey}, owner).Err(); err != nil {
					logrus.Warnf("Failed to release webhook message lock %s: %v", lockKey, err)
				}
			}()
			return fn()
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(messageLockRetry):
		}
	}

	return fmt.Errorf("failed to obtain webhook message state for key %s", stateKey)
}

// upsertMessage posts the message once per key and edits it afterwards. The lock makes
// concurrent deliveries for the same key, on any replica, agree on a single post.
func upsertMessage(ctx context.Context, rdb *redis.Client, m messenger, stateKey string, render renderFunc, ttl time.Duration) error {
	return withMessageLock(ctx, rdb, stateKey, func() error {
		msg, err := render(ctx)
		if err != nil {
			return err
		}

		state, err := getMessageState(ctx, rdb, stateKey, m)
		if err == nil {
			err = m.update(ctx, *state, msg)
			if !errors.Is(err, errMessageGone) {
				return err
			}
			if err := dropMessageState(ctx, rdb, stateKey); err != nil {
				return err
			}
		} else if err != redis.Nil {
			return err
		}

		created, err := m.post(ctx, msg)
		if err != nil {
			return err
		}
		if !m.complete(created) {
			logrus.Debugf("Webhook message for key %s was posted without a reference to it, later events post new messages", stateKey)
			return nil
		}

		payload, err := json.Marshal(created)
		if err != nil {
			return err
		}

		// Not retried: the message is posted, and another attempt would post a second one.
		if err := rdb.Set(ctx, stateKey, payload, ttl).Err(); err != nil {
			return permanentError(fmt.Errorf("message posted, but its reference was not saved, so later events post a new message: %w", err))
		}

		if created.TS != "" {
			logrus.Debugf("Slack message created in channel %s at %s", created.Channel, created.TS)
		} else {
			logrus.Debugf("Discord message %s created for key %s", created.MessageID, stateKey)
		}
		return nil
	})
}

// updateMessageIfExists edits the message if there is one. Without one there is nothing to
// refresh, and a message a person deleted is not brought back by a refresh. It looks under the
// lock, so a post still on its way is waited for rather than taken for no message.
func updateMessageIfExists(ctx context.Context, rdb *redis.Client, m messenger, stateKey string, render renderFunc) error {
	return withMessageLock(ctx, rdb, stateKey, func() error {
		state, err := getMessageState(ctx, rdb, stateKey, m)
		if err == redis.Nil {
			logrus.Debugf("Webhook message state not found for key %s, skipping update", stateKey)
			return nil
		}
		if err != nil {
			return err
		}

		msg, err := render(ctx)
		if err != nil {
			return err
		}
		err = m.update(ctx, *state, msg)
		if errors.Is(err, errMessageGone) {
			return dropMessageState(ctx, rdb, stateKey)
		}
		return err
	})
}

func getMessageState(ctx context.Context, rdb *redis.Client, stateKey string, m messenger) (*messageState, error) {
	payload, err := rdb.Get(ctx, stateKey).Result()
	if err != nil {
		return nil, err
	}

	resetInvalidState := func(reason string, cause error) error {
		if err := rdb.Del(ctx, stateKey).Err(); err != nil {
			if cause != nil {
				return fmt.Errorf("failed to delete invalid webhook message state for key %s after %s: %v: %w", stateKey, reason, cause, err)
			}
			return fmt.Errorf("failed to delete invalid webhook message state for key %s: %w", stateKey, err)
		}

		entry := logrus.WithField("state_key", stateKey)
		if cause != nil {
			entry = entry.WithError(cause)
		}
		entry.Warnf("Deleted invalid webhook message state: %s", reason)

		return redis.Nil
	}

	var state messageState
	if err := json.Unmarshal([]byte(payload), &state); err != nil {
		return nil, resetInvalidState("failed to decode payload", err)
	}
	if !m.complete(state) {
		return nil, resetInvalidState("payload is incomplete", nil)
	}

	return &state, nil
}

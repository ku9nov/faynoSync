package webhooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/slack-go/slack"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const (
	slackSettingsCollection = "slack_settings"
	slackBotTokenPrefix     = "xoxb-"
	maxSlackTokenLength     = 256
)

// slackAPIURL is replaced by tests only. The host never comes from user input, which is why
// the bot calls do not go through the SSRF policy.
var slackAPIURL = slack.APIURL

var (
	ErrSlackNotConfigured   = errors.New("configure the Slack bot in Settings")
	ErrSlackTokenRejected   = errors.New("Slack rejected the token")
	ErrSlackTokenUnverified = errors.New("could not verify the token with Slack")
	ErrInvalidSlackToken    = fmt.Errorf("token must be a Slack bot token (%s…), up to %d characters, without spaces", slackBotTokenPrefix, maxSlackTokenLength)
)

// The edit hits a message that is no longer there, or one this token cannot edit any more
// (another bot, another workspace): post a new one instead.
var slackGoneErrors = []string{"message_not_found", "cant_update_message", "channel_not_found"}

var slackTransientErrors = []string{"internal_error", "fatal_error", "service_unavailable", "request_timeout", "ratelimited"}

// SlackSettings holds an admin's bot token. It lives apart from the admin document, so no
// read of the admin can carry the token along, and is stored sealed with SECRETS_ENCRYPTION_KEY.
type SlackSettings struct {
	Owner          string    `bson:"owner"`
	BotToken       string    `bson:"-"`
	SealedBotToken string    `bson:"bot_token"`
	TeamID         string    `bson:"team_id"`
	TeamName       string    `bson:"team_name"`
	BotUserID      string    `bson:"bot_user_id"`
	BotUserName    string    `bson:"bot_user_name"`
	DefaultChannel string    `bson:"default_channel,omitempty"`
	UpdatedAt      time.Time `bson:"updated_at"`
	UpdatedBy      string    `bson:"updated_by"`
	tokenErr       error
}

func slackTokenAAD(owner string) string {
	return slackSettingsCollection + "/" + owner + "/bot_token"
}

func (s *SlackSettings) open() {
	s.BotToken, s.tokenErr = openSecret(s.SealedBotToken, slackTokenAAD(s.Owner))
}

// Token is the saved bot token, or why it cannot be read. The settings themselves still load
// without the key, so the admin can see and replace them.
func (s *SlackSettings) Token() (string, error) {
	if s.tokenErr != nil {
		return "", openError("Slack bot token", "save the token again in Settings", s.tokenErr)
	}
	return s.BotToken, nil
}

type SlackSettingsView struct {
	Configured     bool       `json:"configured"`
	TeamID         string     `json:"team_id,omitempty"`
	TeamName       string     `json:"team_name,omitempty"`
	BotUserID      string     `json:"bot_user_id,omitempty"`
	BotUserName    string     `json:"bot_user_name,omitempty"`
	DefaultChannel string     `json:"default_channel,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	UpdatedBy      string     `json:"updated_by,omitempty"`
	// Problem says why the saved token cannot be read, and what fixes it.
	Problem string `json:"problem,omitempty"`
}

func (s *SlackSettings) View() SlackSettingsView {
	if s == nil {
		return SlackSettingsView{}
	}
	updatedAt := s.UpdatedAt
	view := SlackSettingsView{
		Configured:     true,
		TeamID:         s.TeamID,
		TeamName:       s.TeamName,
		BotUserID:      s.BotUserID,
		BotUserName:    s.BotUserName,
		DefaultChannel: s.DefaultChannel,
		UpdatedAt:      &updatedAt,
		UpdatedBy:      s.UpdatedBy,
	}
	if _, err := s.Token(); err != nil {
		view.Problem = err.Error()
	}
	return view
}

func ValidateSlackToken(token string) error {
	if !strings.HasPrefix(token, slackBotTokenPrefix) || len(token) > maxSlackTokenLength || strings.ContainsAny(token, " \t\r\n") {
		return ErrInvalidSlackToken
	}
	return nil
}

func GetSlackSettings(ctx context.Context, db *mongo.Database, owner string) (*SlackSettings, error) {
	var settings SlackSettings
	err := db.Collection(slackSettingsCollection).FindOne(ctx, bson.M{"owner": owner}).Decode(&settings)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, ErrSlackNotConfigured
	}
	if err != nil {
		return nil, err
	}
	settings.open()
	return &settings, nil
}

// SaveSlackSettings seals BotToken when it is set. Without it the stored token stays as it is,
// so the default channel can change while the token cannot be read.
func SaveSlackSettings(ctx context.Context, db *mongo.Database, settings *SlackSettings) error {
	if settings.BotToken != "" {
		sealed, err := sealSecret(settings.BotToken, slackTokenAAD(settings.Owner))
		if err != nil {
			return err
		}
		settings.SealedBotToken = sealed
		settings.tokenErr = nil
	}
	_, err := db.Collection(slackSettingsCollection).ReplaceOne(ctx,
		bson.M{"owner": settings.Owner},
		settings,
		options.Replace().SetUpsert(true),
	)
	return err
}

func DeleteSlackSettings(ctx context.Context, db *mongo.Database, owner string) (bool, error) {
	result, err := db.Collection(slackSettingsCollection).DeleteOne(ctx, bson.M{"owner": owner})
	if err != nil {
		return false, err
	}
	return result.DeletedCount > 0, nil
}

func newSlackClient(token string) *slack.Client {
	return slack.New(token,
		slack.OptionHTTPClient(&http.Client{Timeout: requestTimeout}),
		slack.OptionAPIURL(slackAPIURL),
	)
}

// VerifySlackToken asks Slack who the token belongs to, so a wrong token fails when it is
// saved rather than on the first delivery.
func VerifySlackToken(ctx context.Context, token string) (*slack.AuthTestResponse, error) {
	identity, err := newSlackClient(token).AuthTestContext(ctx)
	var apiErr slack.SlackErrorResponse
	if errors.As(err, &apiErr) {
		return nil, fmt.Errorf("%w: %s", ErrSlackTokenRejected, apiErr.Err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSlackTokenUnverified, err)
	}
	return identity, nil
}

type slackBotMessenger struct {
	api     *slack.Client
	channel string
}

func (m *slackBotMessenger) statusCode() int { return 0 }

func (m *slackBotMessenger) complete(state messageState) bool {
	return state.Channel != "" && state.TS != ""
}

// slackOptions reuses the incoming-webhook rendering: the same blocks, decoded into slack-go's.
func slackOptions(msg message) ([]slack.MsgOption, error) {
	payload := slackMessage(msg)
	raw, err := json.Marshal(payload.Blocks)
	if err != nil {
		return nil, permanentError(err)
	}
	var blocks slack.Blocks
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return nil, permanentError(fmt.Errorf("failed to build Slack blocks: %w", err))
	}
	return []slack.MsgOption{slack.MsgOptionBlocks(blocks.BlockSet...), slack.MsgOptionText(payload.Text, false)}, nil
}

func (m *slackBotMessenger) post(ctx context.Context, msg message) (messageState, error) {
	options, err := slackOptions(msg)
	if err != nil {
		return messageState{}, err
	}
	channelID, timestamp, err := m.api.PostMessageContext(ctx, m.channel, options...)
	if err != nil {
		return messageState{}, slackError(err, false)
	}

	logrus.Debugf("Slack message sent to channel %s at %s", channelID, timestamp)
	return messageState{Channel: channelID, TS: timestamp, Target: m.channel}, nil
}

func (m *slackBotMessenger) update(ctx context.Context, state messageState, msg message) error {
	// The webhook moved to another channel: the next message goes there.
	if state.Target != m.channel {
		return errMessageGone
	}
	options, err := slackOptions(msg)
	if err != nil {
		return err
	}
	_, _, _, err = m.api.UpdateMessageContext(ctx, state.Channel, state.TS, options...)
	if err != nil {
		return slackError(err, true)
	}

	logrus.Debugf("Slack message updated in channel %s at %s", state.Channel, state.TS)
	return nil
}

// slackError keeps Slack's error code in the attempt log: not_in_channel or invalid_auth tell
// the owner what to fix. Only failures on Slack's side and the network are retried.
func slackError(err error, updating bool) error {
	var limited *slack.RateLimitedError
	if errors.As(err, &limited) {
		return &sendError{err: err, status: http.StatusTooManyRequests, retryable: true, retryAfter: limited.RetryAfter}
	}
	var apiErr slack.SlackErrorResponse
	if errors.As(err, &apiErr) {
		if updating && slices.Contains(slackGoneErrors, apiErr.Err) {
			return errMessageGone
		}
		return &sendError{err: fmt.Errorf("slack: %s", apiErr.Err), retryable: slices.Contains(slackTransientErrors, apiErr.Err)}
	}
	var statusErr slack.StatusCodeError
	if errors.As(err, &statusErr) {
		_, retryable := classifyStatus(statusErr.Code)
		return &sendError{err: err, status: statusErr.Code, retryable: retryable}
	}
	return &sendError{err: err, retryable: true}
}

package webhooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const (
	MaxWebhooksPerApp = 10
	maxNameLength     = 100
	deliveryRetention = 30 * 24 * time.Hour
)

var (
	ErrWebhookNotFound = errors.New("webhook not found")
	ErrInvalidWebhook  = errors.New("invalid webhook")
)

func ValidateName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > maxNameLength {
		return "", fmt.Errorf("%w: name must be 1-%d characters", ErrInvalidWebhook, maxNameLength)
	}
	return name, nil
}

func ValidateFormat(format string) error {
	switch format {
	case FormatGeneric, FormatDiscord, FormatSlack, FormatSlackBot:
		return nil
	}
	return fmt.Errorf("%w: format must be one of %s, %s, %s, %s", ErrInvalidWebhook, FormatGeneric, FormatDiscord, FormatSlack, FormatSlackBot)
}

func NormalizeEvents(format string, events []string) ([]string, error) {
	requested := make(map[string]bool, len(events))
	for _, event := range events {
		if !IsSubscribableEvent(event) {
			return nil, fmt.Errorf("%w: unknown event %q", ErrInvalidWebhook, event)
		}
		// An incoming webhook cannot edit what it posted, so every upload would be a new message.
		if event == EventVersionUploaded && format == FormatSlack {
			return nil, fmt.Errorf("%w: %s needs the Slack bot mode, an incoming webhook cannot edit its messages", ErrInvalidWebhook, event)
		}
		requested[event] = true
	}
	var normalized []string
	for _, event := range SubscribableEvents {
		if requested[event] {
			normalized = append(normalized, event)
		}
	}
	if len(normalized) == 0 {
		return nil, fmt.Errorf("%w: at least one event is required", ErrInvalidWebhook)
	}
	return normalized, nil
}

func ValidateURL(raw string) error {
	return defaultPolicy.validateURL(raw)
}

const maxSlackChannelLength = 80

// ValidateSlackChannel accepts a channel ID (C…, G…) or a #name, as chat.postMessage takes them.
func ValidateSlackChannel(channel string) (string, error) {
	channel = strings.TrimSpace(channel)
	invalid := fmt.Errorf("%w: channel must be a Slack channel ID (C… or G…) or #name, up to %d characters, without spaces", ErrInvalidWebhook, maxSlackChannelLength)
	if channel == "" || utf8.RuneCountInString(channel) > maxSlackChannelLength || strings.IndexFunc(channel, unicode.IsSpace) >= 0 {
		return "", invalid
	}
	if !slackChannelID.MatchString(channel) && !(strings.HasPrefix(channel, "#") && len(channel) > 1) {
		return "", invalid
	}
	return channel, nil
}

var slackChannelID = regexp.MustCompile(`^[CG][A-Z0-9]{2,}$`)

// MaskURL hides the part of a Discord or Slack URL that works as its password.
// A generic URL is shown as is: its secret is the signing key, kept apart.
func MaskURL(format, raw string) string {
	if format == FormatGeneric {
		return raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return ""
	}
	segments := strings.Split(strings.TrimSuffix(parsed.EscapedPath(), "/"), "/")
	if len(segments) > 1 && segments[len(segments)-1] != "" {
		segments[len(segments)-1] = "***"
	}
	return parsed.Scheme + "://" + parsed.Host + strings.Join(segments, "/")
}

type WebhookView struct {
	ID           string        `json:"id"`
	AppID        string        `json:"app_id"`
	Name         string        `json:"name"`
	URL          string        `json:"url"`
	Channel      string        `json:"channel,omitempty"`
	Format       string        `json:"format"`
	Events       []string      `json:"events"`
	Enabled      bool          `json:"enabled"`
	SecretPrefix string        `json:"secret_prefix,omitempty"`
	CreatedBy    string        `json:"created_by"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	LastDelivery *LastDelivery `json:"last_delivery,omitempty"`
	// Problem says why the URL or signing secret cannot be read, and what fixes it.
	Problem string `json:"problem,omitempty"`
}

func (w *Webhook) View() WebhookView {
	view := WebhookView{
		ID:           w.ID.Hex(),
		AppID:        w.AppID.Hex(),
		Name:         w.Name,
		URL:          MaskURL(w.Format, w.URL),
		Channel:      w.Channel,
		Format:       w.Format,
		Events:       w.Events,
		Enabled:      w.Enabled,
		SecretPrefix: w.SecretPrefix,
		CreatedBy:    w.CreatedBy,
		CreatedAt:    w.CreatedAt,
		UpdatedAt:    w.UpdatedAt,
		LastDelivery: w.LastDelivery,
	}
	if w.openErr != nil {
		view.Problem = w.openErr.Error()
	}
	return view
}

type DeliveryView struct {
	ID            string          `json:"id"`
	WebhookID     string          `json:"webhook_id"`
	Event         string          `json:"event"`
	Status        string          `json:"status"`
	Attempts      int             `json:"attempts"`
	NextAttemptAt *time.Time      `json:"next_attempt_at,omitempty"`
	AttemptLog    []Attempt       `json:"attempt_log"`
	CreatedAt     time.Time       `json:"created_at"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	Payload       json.RawMessage `json:"payload"`
}

func (d *Delivery) View() DeliveryView {
	view := DeliveryView{
		ID:         d.ID.Hex(),
		WebhookID:  d.WebhookID.Hex(),
		Event:      d.Event,
		Status:     d.Status,
		Attempts:   d.Attempts,
		AttemptLog: d.AttemptLog,
		CreatedAt:  d.CreatedAt,
		FinishedAt: d.FinishedAt,
		Payload:    json.RawMessage(d.Payload),
	}
	if view.AttemptLog == nil {
		view.AttemptLog = []Attempt{}
	}
	if d.Status == StatusPending {
		view.NextAttemptAt = d.NextAttemptAt
	}
	if !json.Valid(view.Payload) {
		view.Payload = json.RawMessage("null")
	}
	return view
}

func webhookAAD(id primitive.ObjectID, field string) string {
	return "webhooks/" + id.Hex() + "/" + field
}

func (w *Webhook) seal() error {
	var err error
	if w.SealedURL, err = sealSecret(w.URL, webhookAAD(w.ID, "url")); err != nil {
		return err
	}
	w.SealedSecret, err = sealSecret(w.Secret, webhookAAD(w.ID, "secret"))
	return err
}

func (w *Webhook) open() {
	var err error
	if w.URL, err = openSecret(w.SealedURL, webhookAAD(w.ID, "url")); err != nil {
		w.openErr = openError("webhook URL", "edit the webhook and enter the URL again", err)
		return
	}
	if w.Secret, err = openSecret(w.SealedSecret, webhookAAD(w.ID, "secret")); err != nil {
		w.openErr = openError("webhook signing secret", "rotate the secret", err)
	}
}

// openError tells the owner what to do: a missing key is the operator's to set, a value the
// key does not open has to be saved again.
func openError(field, fix string, err error) error {
	if IsSecretsConfigError(err) {
		return fmt.Errorf("%s: %w", field, err)
	}
	return fmt.Errorf("%s: %w; %s", field, err, fix)
}

func openAll(webhooks []*Webhook) []*Webhook {
	for _, webhook := range webhooks {
		webhook.open()
	}
	return webhooks
}

func ListWebhooks(ctx context.Context, db *mongo.Database, appID primitive.ObjectID, owner string) ([]*Webhook, error) {
	cursor, err := db.Collection(webhooksCollection).Find(ctx,
		bson.M{"app_id": appID, "owner": owner},
		options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}}),
	)
	if err != nil {
		return nil, err
	}
	webhooks := []*Webhook{}
	if err := cursor.All(ctx, &webhooks); err != nil {
		return nil, err
	}
	return openAll(webhooks), nil
}

func CountWebhooks(ctx context.Context, db *mongo.Database, appID primitive.ObjectID) (int64, error) {
	return db.Collection(webhooksCollection).CountDocuments(ctx, bson.M{"app_id": appID})
}

func InsertWebhook(ctx context.Context, db *mongo.Database, webhook *Webhook) error {
	if err := webhook.seal(); err != nil {
		return err
	}
	_, err := db.Collection(webhooksCollection).InsertOne(ctx, webhook)
	return err
}

func GetWebhook(ctx context.Context, db *mongo.Database, id primitive.ObjectID) (*Webhook, error) {
	var webhook Webhook
	err := db.Collection(webhooksCollection).FindOne(ctx, bson.M{"_id": id}).Decode(&webhook)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, ErrWebhookNotFound
	}
	if err != nil {
		return nil, err
	}
	webhook.open()
	return &webhook, nil
}

// UpdateWebhook takes url and secret in plain text and stores them sealed.
func UpdateWebhook(ctx context.Context, db *mongo.Database, id primitive.ObjectID, set bson.M) (*Webhook, error) {
	for _, field := range []string{"url", "secret"} {
		if value, ok := set[field].(string); ok {
			sealed, err := sealSecret(value, webhookAAD(id, field))
			if err != nil {
				return nil, err
			}
			set[field] = sealed
		}
	}
	set["updated_at"] = time.Now().UTC()
	var webhook Webhook
	err := db.Collection(webhooksCollection).FindOneAndUpdate(ctx,
		bson.M{"_id": id},
		bson.M{"$set": set},
		options.FindOneAndUpdate().SetReturnDocument(options.After),
	).Decode(&webhook)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, ErrWebhookNotFound
	}
	if err != nil {
		return nil, err
	}
	webhook.open()
	return &webhook, nil
}

// DeleteWebhook also drops its deliveries, pending ones included, so nothing is sent
// to a receiver the owner has just removed.
func DeleteWebhook(ctx context.Context, db *mongo.Database, id primitive.ObjectID) error {
	result, err := db.Collection(webhooksCollection).DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if result.DeletedCount == 0 {
		return ErrWebhookNotFound
	}
	_, err = db.Collection(deliveriesCollection).DeleteMany(ctx, bson.M{"webhook_id": id})
	return err
}

func ListDeliveries(ctx context.Context, db *mongo.Database, webhookID primitive.ObjectID, status string, page, limit int64) ([]*Delivery, int64, error) {
	filter := bson.M{"webhook_id": webhookID}
	if status != "" {
		filter["status"] = status
	}
	collection := db.Collection(deliveriesCollection)
	total, err := collection.CountDocuments(ctx, filter)
	if err != nil {
		return nil, 0, err
	}
	if page-1 > math.MaxInt64/limit {
		return []*Delivery{}, total, nil
	}
	cursor, err := collection.Find(ctx, filter, options.Find().
		SetSort(bson.D{{Key: "created_at", Value: -1}, {Key: "_id", Value: -1}}).
		SetSkip((page-1)*limit).
		SetLimit(limit),
	)
	if err != nil {
		return nil, 0, err
	}
	deliveries := []*Delivery{}
	if err := cursor.All(ctx, &deliveries); err != nil {
		return nil, 0, err
	}
	return deliveries, total, nil
}

func IsDeliveryStatus(status string) bool {
	switch status {
	case StatusPending, StatusDelivering, StatusSucceeded, StatusFailed:
		return true
	}
	return false
}

// eventWebhooks returns the enabled webhooks subscribed to event. For a version event it
// also returns the Discord and Slack bot webhooks subscribed to another version event: they
// may already show a card for the version, and the change must reach it.
func eventWebhooks(ctx context.Context, db *mongo.Database, appID primitive.ObjectID, event string) ([]*Webhook, error) {
	filter := bson.M{"app_id": appID, "enabled": true, "events": event}
	if isVersionEvent(event) {
		filter = bson.M{"app_id": appID, "enabled": true, "$or": []bson.M{
			{"events": event},
			{"format": bson.M{"$in": []string{FormatDiscord, FormatSlackBot}}, "events": bson.M{"$in": versionEvents}},
		}}
	}
	cursor, err := db.Collection(webhooksCollection).Find(ctx, filter)
	if err != nil {
		return nil, err
	}
	var webhooks []*Webhook
	if err := cursor.All(ctx, &webhooks); err != nil {
		return nil, err
	}
	return openAll(webhooks), nil
}

type appMeta struct {
	ID      primitive.ObjectID `bson:"_id"`
	AppName string             `bson:"app_name"`
	Owner   string             `bson:"owner"`
}

func findApp(ctx context.Context, db *mongo.Database, filter bson.M) (*appMeta, error) {
	if _, ok := filter["app_name"]; !ok {
		filter["app_name"] = bson.M{"$exists": true}
	}
	var app appMeta
	err := db.Collection("apps_meta").FindOne(ctx, filter,
		options.FindOne().SetProjection(bson.M{"app_name": 1, "owner": 1}),
	).Decode(&app)
	if err != nil {
		return nil, err
	}
	return &app, nil
}

package webhooks

import (
	"time"

	"go.mongodb.org/mongo-driver/bson/primitive"
)

const (
	webhooksCollection   = "webhooks"
	deliveriesCollection = "webhook_deliveries"
)

const (
	FormatGeneric  = "generic"
	FormatDiscord  = "discord"
	FormatSlack    = "slack"
	FormatSlackBot = "slack_bot"
)

// Formats that keep one message per version and edit it, instead of posting per event.
func keepsVersionCard(format string) bool {
	return format == FormatDiscord || format == FormatSlackBot
}

const (
	StatusPending    = "pending"
	StatusDelivering = "delivering"
	StatusSucceeded  = "succeeded"
	StatusFailed     = "failed"
	statusRetrying   = "retrying"
)

// Webhook holds URL and Secret in plain text in memory only: the store functions write them
// sealed to the url and secret fields and open them on every read.
type Webhook struct {
	ID           primitive.ObjectID `bson:"_id"`
	AppID        primitive.ObjectID `bson:"app_id"`
	Owner        string             `bson:"owner"`
	Name         string             `bson:"name"`
	URL          string             `bson:"-"`
	SealedURL    string             `bson:"url"`
	Channel      string             `bson:"channel,omitempty"`
	Format       string             `bson:"format"`
	Events       []string           `bson:"events"`
	Enabled      bool               `bson:"enabled"`
	Secret       string             `bson:"-"`
	SealedSecret string             `bson:"secret,omitempty"`
	SecretPrefix string             `bson:"secret_prefix,omitempty"`
	CreatedBy    string             `bson:"created_by"`
	CreatedAt    time.Time          `bson:"created_at"`
	UpdatedAt    time.Time          `bson:"updated_at"`
	LastDelivery *LastDelivery      `bson:"last_delivery,omitempty"`
	// openErr is why URL or Secret could not be opened. The webhook can still be listed,
	// edited and deleted; deliveries fail with it.
	openErr error
}

type LastDelivery struct {
	Status     string    `bson:"status" json:"status"`
	At         time.Time `bson:"at" json:"at"`
	StatusCode int       `bson:"status_code,omitempty" json:"status_code,omitempty"`
}

type Delivery struct {
	ID            primitive.ObjectID `bson:"_id"`
	WebhookID     primitive.ObjectID `bson:"webhook_id"`
	AppID         primitive.ObjectID `bson:"app_id"`
	Owner         string             `bson:"owner"`
	Event         string             `bson:"event"`
	SourceEvent   string             `bson:"source_event,omitempty"` // the event behind a version.updated refresh
	Payload       string             `bson:"payload"`
	Status        string             `bson:"status"`
	Attempts      int                `bson:"attempts"`
	NextAttemptAt *time.Time         `bson:"next_attempt_at,omitempty"`
	LeaseUntil    *time.Time         `bson:"lease_until,omitempty"`
	AttemptLog    []Attempt          `bson:"attempt_log"`
	CreatedAt     time.Time          `bson:"created_at"`
	FinishedAt    *time.Time         `bson:"finished_at,omitempty"`
	ExpireAt      *time.Time         `bson:"expire_at,omitempty"`
}

type Attempt struct {
	At              time.Time `bson:"at" json:"at"`
	StatusCode      int       `bson:"status_code,omitempty" json:"status_code,omitempty"`
	Error           string    `bson:"error,omitempty" json:"error,omitempty"`
	DurationMs      int64     `bson:"duration_ms" json:"duration_ms"`
	ResponseSnippet string    `bson:"response_snippet,omitempty" json:"response_snippet,omitempty"`
}

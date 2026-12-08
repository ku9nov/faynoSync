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
	FormatGeneric = "generic"
	FormatDiscord = "discord"
	FormatSlack   = "slack"
)

const (
	StatusPending    = "pending"
	StatusDelivering = "delivering"
	StatusSucceeded  = "succeeded"
	StatusFailed     = "failed"
	statusRetrying   = "retrying"
)

type Webhook struct {
	ID           primitive.ObjectID `bson:"_id"`
	AppID        primitive.ObjectID `bson:"app_id"`
	Owner        string             `bson:"owner"`
	Name         string             `bson:"name"`
	URL          string             `bson:"url"`
	Format       string             `bson:"format"`
	Events       []string           `bson:"events"`
	Enabled      bool               `bson:"enabled"`
	Secret       string             `bson:"secret,omitempty"`
	SecretPrefix string             `bson:"secret_prefix,omitempty"`
	CreatedBy    string             `bson:"created_by"`
	CreatedAt    time.Time          `bson:"created_at"`
	UpdatedAt    time.Time          `bson:"updated_at"`
	LastDelivery *LastDelivery      `bson:"last_delivery,omitempty"`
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

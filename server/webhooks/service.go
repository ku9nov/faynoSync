package webhooks

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

const (
	envAllowPrivate = "WEBHOOKS_ALLOW_PRIVATE_NETWORKS"
	emitTimeout     = 15 * time.Second
)

// Read on every check, so the instance option applies without a restart of the dispatcher.
var defaultPolicy = addressPolicy{allowPrivate: func() bool { return viper.GetBool(envAllowPrivate) }}

var defaultClient = defaultPolicy.newClient()

type service struct {
	db   *mongo.Database
	wake chan struct{}
}

var (
	currentMu sync.RWMutex
	current   *service
)

func currentService() *service {
	currentMu.RLock()
	defer currentMu.RUnlock()
	return current
}

// Start makes Emit queue events and runs the dispatcher until ctx is done. Every
// replica runs one; deliveries are claimed atomically, so each is sent by one of them.
func Start(ctx context.Context, db *mongo.Database) {
	s := &service{db: db, wake: make(chan struct{}, 1)}
	currentMu.Lock()
	current = s
	currentMu.Unlock()
	go s.run(ctx)
}

func (s *service) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

type DataFunc func(ctx context.Context) (any, error)

// Emit queues event for every enabled webhook of the app subscribed to it. It returns
// at once: lookups, the payload and the inserts run in the background, and data is
// only called when at least one webhook wants the event.
func Emit(appID primitive.ObjectID, event, actor string, data DataFunc) {
	s := currentService()
	if s == nil {
		return
	}
	go s.emit(event, actor, data, func(ctx context.Context) ([]*Webhook, *appMeta, error) {
		hooks, err := subscribedWebhooks(ctx, s.db, appID, event)
		if err != nil || len(hooks) == 0 {
			return nil, nil, err
		}
		app, err := findApp(ctx, s.db, bson.M{"_id": appID})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to load app %s: %w", appID.Hex(), err)
		}
		return hooks, app, nil
	})
}

func EmitByAppName(owner, appName, event, actor string, data DataFunc) {
	s := currentService()
	if s == nil {
		return
	}
	go s.emit(event, actor, data, func(ctx context.Context) ([]*Webhook, *appMeta, error) {
		app, err := findApp(ctx, s.db, bson.M{"owner": owner, "app_name": appName})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to load app %s/%s: %w", owner, appName, err)
		}
		hooks, err := subscribedWebhooks(ctx, s.db, app.ID, event)
		return hooks, app, err
	})
}

func (s *service) emit(event, actor string, data DataFunc, resolve func(ctx context.Context) ([]*Webhook, *appMeta, error)) {
	ctx, cancel := context.WithTimeout(context.Background(), emitTimeout)
	defer cancel()

	hooks, app, err := resolve(ctx)
	if err != nil {
		logrus.Debugf("Webhook event %s not queued: %v", event, err)
		return
	}
	if len(hooks) == 0 {
		return
	}

	payloadData, err := data(ctx)
	if err != nil {
		logrus.Debugf("Webhook event %s for app %s not queued: failed to build payload: %v", event, app.ID.Hex(), err)
		return
	}

	now := time.Now().UTC()
	docs := make([]interface{}, 0, len(hooks))
	for _, hook := range hooks {
		delivery, err := newDelivery(hook, app, event, actor, payloadData, now)
		if err != nil {
			logrus.Debugf("Webhook event %s for webhook %s not queued: %v", event, hook.ID.Hex(), err)
			continue
		}
		delivery.Status = StatusPending
		delivery.NextAttemptAt = &now
		docs = append(docs, delivery)
	}
	if len(docs) == 0 {
		return
	}
	if _, err := s.db.Collection(deliveriesCollection).InsertMany(ctx, docs); err != nil {
		logrus.Debugf("Webhook event %s for app %s not queued: %v", event, app.ID.Hex(), err)
		return
	}
	logrus.Debugf("Webhook event %s for app %s queued for %d webhook(s)", event, app.ID.Hex(), len(docs))
	s.signal()
}

func newDelivery(hook *Webhook, app *appMeta, event, actor string, data any, now time.Time) (*Delivery, error) {
	id := primitive.NewObjectID()
	envelope := Envelope{
		PayloadVersion: PayloadVersion,
		DeliveryID:     id.Hex(),
		Event:          event,
		OccurredAt:     now,
		App:            AppRef{ID: app.ID.Hex(), Name: app.AppName},
		Data:           data,
	}
	if actor != "" {
		envelope.Actor = &actor
	}
	payload, err := marshalJSON(envelope)
	if err != nil {
		return nil, fmt.Errorf("failed to encode payload: %w", err)
	}
	return &Delivery{
		ID:         id,
		WebhookID:  hook.ID,
		AppID:      hook.AppID,
		Owner:      hook.Owner,
		Event:      event,
		Payload:    string(payload),
		AttemptLog: []Attempt{},
		CreatedAt:  now,
	}, nil
}

// SendTest delivers a ping once, in the request, and records it like any other delivery.
// It is never retried: the caller sees the outcome right away.
func SendTest(ctx context.Context, db *mongo.Database, hook *Webhook, appName, actor string) (*Delivery, error) {
	now := time.Now().UTC()
	delivery, err := newDelivery(hook, &appMeta{ID: hook.AppID, AppName: appName}, EventPing, actor, PingData{Message: "Test delivery from faynoSync"}, now)
	if err != nil {
		return nil, err
	}
	delivery.Attempts = 1

	result := attempt(ctx, defaultClient, hook, delivery)
	finished := time.Now().UTC()
	expire := finished.Add(deliveryRetention)
	delivery.Status = StatusFailed
	if result.success {
		delivery.Status = StatusSucceeded
	}
	delivery.AttemptLog = append(delivery.AttemptLog, result.log)
	delivery.FinishedAt = &finished
	delivery.ExpireAt = &expire

	if _, err := db.Collection(deliveriesCollection).InsertOne(ctx, delivery); err != nil {
		return nil, err
	}
	setLastDelivery(ctx, db, hook.ID, delivery.Status, result.log)
	return delivery, nil
}

func RotateSecret(ctx context.Context, db *mongo.Database, id primitive.ObjectID) (string, *Webhook, error) {
	secret, prefix, err := GenerateSecret()
	if err != nil {
		return "", nil, err
	}
	hook, err := UpdateWebhook(ctx, db, id, bson.M{"secret": secret, "secret_prefix": prefix})
	if err != nil {
		return "", nil, err
	}
	return secret, hook, nil
}

func setLastDelivery(ctx context.Context, db *mongo.Database, webhookID primitive.ObjectID, status string, log Attempt) {
	_, err := db.Collection(webhooksCollection).UpdateOne(ctx,
		bson.M{"_id": webhookID},
		bson.M{"$set": bson.M{"last_delivery": LastDelivery{Status: status, At: log.At, StatusCode: log.StatusCode}}},
	)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		logrus.Debugf("Failed to record last delivery of webhook %s: %v", webhookID.Hex(), err)
	}
}

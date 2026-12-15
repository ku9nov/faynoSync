package webhooks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"faynoSync/server/model"

	"github.com/go-redis/redis/v8"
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

// VersionFetcher reads a version as it is stored now; the app repository is one.
type VersionFetcher interface {
	FetchAppByID(id primitive.ObjectID, ctx context.Context) ([]*model.SpecificAppWithoutIDs, error)
}

type service struct {
	db *mongo.Database
	// rdb holds which message shows each version. Without it no message is ever edited:
	// every event posts a new one.
	rdb *redis.Client
	// versions renders a card from the version as stored when it is delivered, so a late retry
	// of an older event cannot put back what a newer one showed. Without it, the event's snapshot.
	versions VersionFetcher
	client   *http.Client
	wake     chan struct{}
}

func (s *service) httpClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return defaultClient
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
func Start(ctx context.Context, db *mongo.Database, rdb *redis.Client, versions VersionFetcher) {
	s := &service{db: db, rdb: rdb, versions: versions, wake: make(chan struct{}, 1)}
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
	EmitVersion(appID, primitive.NilObjectID, event, actor, data)
}

// EmitWithResult is Emit for a caller that must know whether the event was queued: done gets
// true once at least one delivery is stored, and false when none is, including when no webhook
// wants the event.
func EmitWithResult(appID primitive.ObjectID, event, actor string, data DataFunc, done func(queued bool)) {
	s := currentService()
	if s == nil {
		done(false)
		return
	}
	go func() {
		queued, err := s.emit(event, actor, primitive.NilObjectID, data, s.resolveByID(appID, event))
		done(err == nil && queued > 0)
	}()
}

func EmitByAppName(owner, appName, event, actor string, data DataFunc) {
	EmitVersionByAppName(owner, appName, primitive.NilObjectID, event, actor, data)
}

// EmitVersion queues a version event. Besides its subscribers, the Discord and Slack bot
// webhooks that already show a card for the version but did not subscribe to this event get
// version.updated, so their card does not go stale.
func EmitVersion(appID, versionID primitive.ObjectID, event, actor string, data DataFunc) {
	s := currentService()
	if s == nil {
		return
	}
	go s.emit(event, actor, versionID, data, s.resolveByID(appID, event))
}

func (s *service) resolveByID(appID primitive.ObjectID, event string) func(ctx context.Context) ([]*Webhook, *appMeta, error) {
	return func(ctx context.Context) ([]*Webhook, *appMeta, error) {
		hooks, err := eventWebhooks(ctx, s.db, appID, event)
		if err != nil || len(hooks) == 0 {
			return nil, nil, err
		}
		app, err := findApp(ctx, s.db, bson.M{"_id": appID})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to load app %s: %w", appID.Hex(), err)
		}
		return hooks, app, nil
	}
}

func EmitVersionByAppName(owner, appName string, versionID primitive.ObjectID, event, actor string, data DataFunc) {
	s := currentService()
	if s == nil {
		return
	}
	go s.emit(event, actor, versionID, data, func(ctx context.Context) ([]*Webhook, *appMeta, error) {
		app, err := findApp(ctx, s.db, bson.M{"owner": owner, "app_name": appName})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to load app %s/%s: %w", owner, appName, err)
		}
		hooks, err := eventWebhooks(ctx, s.db, app.ID, event)
		return hooks, app, err
	})
}

// deliveryEvent is the event a webhook gets for event: the event itself when it subscribed,
// version.updated when it only has a card to keep current, nothing otherwise.
func (s *service) deliveryEvent(ctx context.Context, hook *Webhook, event string, versionID primitive.ObjectID) string {
	if slices.Contains(hook.Events, event) {
		return event
	}
	if !keepsVersionCard(hook.Format) || versionID.IsZero() || s.rdb == nil {
		return ""
	}
	exists, err := hasMessageOrPost(ctx, s.rdb, buildMessageStateKey(hook.ID, versionID))
	if err != nil {
		// Queued anyway: version.updated only edits a card it finds, so it creates none.
		logrus.Debugf("Webhook %s: failed to check for a card of version %s: %v", hook.ID.Hex(), versionID.Hex(), err)
		return EventVersionUpdated
	}
	if !exists {
		return ""
	}
	return EventVersionUpdated
}

// emit returns how many deliveries it queued, and the error when it could not queue them.
func (s *service) emit(event, actor string, versionID primitive.ObjectID, data DataFunc, resolve func(ctx context.Context) ([]*Webhook, *appMeta, error)) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), emitTimeout)
	defer cancel()

	hooks, app, err := resolve(ctx)
	if err != nil {
		logrus.Debugf("Webhook event %s not queued: %v", event, err)
		return 0, err
	}
	events := make(map[primitive.ObjectID]string, len(hooks))
	for _, hook := range hooks {
		if hookEvent := s.deliveryEvent(ctx, hook, event, versionID); hookEvent != "" {
			events[hook.ID] = hookEvent
		}
	}
	if len(events) == 0 {
		return 0, nil
	}

	payloadData, err := data(ctx)
	if err != nil {
		logrus.Debugf("Webhook event %s for app %s not queued: failed to build payload: %v", event, app.ID.Hex(), err)
		return 0, err
	}

	now := time.Now().UTC()
	docs := make([]interface{}, 0, len(events))
	for _, hook := range hooks {
		hookEvent, ok := events[hook.ID]
		if !ok {
			continue
		}
		delivery, err := newDelivery(hook, app, hookEvent, actor, payloadData, now)
		if err != nil {
			logrus.Debugf("Webhook event %s for webhook %s not queued: %v", event, hook.ID.Hex(), err)
			continue
		}
		if hookEvent != event {
			delivery.SourceEvent = event
		}
		delivery.Status = StatusPending
		delivery.NextAttemptAt = &now
		docs = append(docs, delivery)
	}
	if len(docs) == 0 {
		return 0, nil
	}
	if _, err := s.db.Collection(deliveriesCollection).InsertMany(ctx, docs); err != nil {
		logrus.Debugf("Webhook event %s for app %s not queued: %v", event, app.ID.Hex(), err)
		return 0, err
	}
	logrus.Debugf("Webhook event %s for app %s queued for %d webhook(s)", event, app.ID.Hex(), len(docs))
	s.signal()
	return len(docs), nil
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

	result := (&service{db: db}).attempt(ctx, hook, delivery)
	finished := time.Now().UTC()
	expire := finished.Add(deliveryRetention)
	delivery.Status = StatusFailed
	if result.success {
		delivery.Status = StatusSucceeded
	}
	delivery.AttemptLog = append(delivery.AttemptLog, result.log)
	delivery.FinishedAt = &finished
	delivery.ExpireAt = &expire

	// The ping has been sent: a caller who disconnects now must not cost it its history row.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusOperation)
	defer cancel()
	if _, err := db.Collection(deliveriesCollection).InsertOne(recordCtx, delivery); err != nil {
		return nil, err
	}
	setLastDelivery(recordCtx, db, hook.ID, delivery.Status, result.log)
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

// An attempt that started earlier but finished later does not replace the newer one's outcome.
func setLastDelivery(ctx context.Context, db *mongo.Database, webhookID primitive.ObjectID, status string, log Attempt) {
	_, err := db.Collection(webhooksCollection).UpdateOne(ctx,
		bson.M{"_id": webhookID, "$or": []bson.M{
			{"last_delivery.at": bson.M{"$exists": false}},
			{"last_delivery.at": bson.M{"$lte": log.At}},
		}},
		bson.M{"$set": bson.M{"last_delivery": LastDelivery{Status: status, At: log.At, StatusCode: log.StatusCode}}},
	)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		logrus.Debugf("Failed to record last delivery of webhook %s: %v", webhookID.Hex(), err)
	}
}

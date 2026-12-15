package webhooks

import (
	"context"
	"os"
	"testing"
	"time"

	"faynoSync/mongod"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

func mongoTestDB(t *testing.T) *mongo.Database {
	t.Helper()
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	client, config := mongod.ConnectToDatabase(mongoURL)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	return client.Database(config.Database)
}

// To verify: In process return without recording when GetWebhook fails; the delivery stays
// "delivering" with an empty attempt log until its lease runs out.
func TestProcessRecordsWebhookLoadFailure(t *testing.T) {
	db := mongoTestDB(t)
	ctx := context.Background()
	webhookID := primitive.NewObjectID()
	// A type mismatch makes GetWebhook fail on decode rather than with not-found.
	_, err := db.Collection(webhooksCollection).InsertOne(ctx, bson.M{"_id": webhookID, "enabled": "yes"})
	require.NoError(t, err)

	now := time.Now().UTC()
	lease := now.Add(leaseDuration)
	delivery := &Delivery{
		ID: primitive.NewObjectID(), WebhookID: webhookID, AppID: primitive.NewObjectID(),
		Event: EventVersionPublished, Payload: "{}", Status: StatusDelivering, Attempts: 1,
		NextAttemptAt: &now, LeaseUntil: &lease, AttemptLog: []Attempt{}, CreatedAt: now,
	}
	_, err = db.Collection(deliveriesCollection).InsertOne(ctx, delivery)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.Collection(webhooksCollection).DeleteOne(ctx, bson.M{"_id": webhookID})
		_, _ = db.Collection(deliveriesCollection).DeleteOne(ctx, bson.M{"_id": delivery.ID})
	})

	(&service{db: db}).process(ctx, delivery)

	var stored Delivery
	require.NoError(t, db.Collection(deliveriesCollection).FindOne(ctx, bson.M{"_id": delivery.ID}).Decode(&stored))
	assert.Equal(t, StatusPending, stored.Status)
	assert.Nil(t, stored.LeaseUntil)
	require.NotNil(t, stored.NextAttemptAt)
	assert.True(t, stored.NextAttemptAt.After(now))
	require.Len(t, stored.AttemptLog, 1)
	assert.Contains(t, stored.AttemptLog[0].Error, "failed to load webhook")
}

// To verify: In EmitWithResult report queued when emit returned no error; the event no webhook
// wanted is reported as queued.
func TestEmitWithResultReportsWhetherQueued(t *testing.T) {
	db := mongoTestDB(t)
	ctx := context.Background()
	appID := primitive.NewObjectID()
	webhookID := primitive.NewObjectID()
	_, err := db.Collection(webhooksCollection).InsertOne(ctx, bson.M{
		"_id": webhookID, "app_id": appID, "format": FormatGeneric, "enabled": true, "events": []string{EventTufBumpFailed},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.Collection(webhooksCollection).DeleteOne(ctx, bson.M{"_id": webhookID})
		_, _ = db.Collection("apps_meta").DeleteOne(ctx, bson.M{"_id": appID})
		_, _ = db.Collection(deliveriesCollection).DeleteMany(ctx, bson.M{"webhook_id": webhookID})
	})

	currentMu.Lock()
	saved := current
	current = &service{db: db, wake: make(chan struct{}, 1)}
	currentMu.Unlock()
	t.Cleanup(func() {
		currentMu.Lock()
		current = saved
		currentMu.Unlock()
	})
	data := func(context.Context) (any, error) { return TufBumpFailedData{Stage: BumpStageResign}, nil }

	result := func(event string) bool {
		done := make(chan bool, 1)
		EmitWithResult(appID, event, "", data, func(queued bool) { done <- queued })
		select {
		case queued := <-done:
			return queued
		case <-time.After(10 * time.Second):
			t.Fatal("done was not called")
			return false
		}
	}

	assert.False(t, result(EventTufBumpFailed), "the app is missing, so the event cannot be queued")

	_, err = db.Collection("apps_meta").InsertOne(ctx, bson.M{"_id": appID, "app_name": "bump-" + appID.Hex(), "owner": "admin"})
	require.NoError(t, err)
	assert.False(t, result(EventTufPublishFailed), "no webhook wants the event, so nothing is queued")
	require.True(t, result(EventTufBumpFailed))
	count, err := db.Collection(deliveriesCollection).CountDocuments(ctx, bson.M{"webhook_id": webhookID})
	require.NoError(t, err)
	assert.Equal(t, int64(1), count, "done reports queued only once the delivery is stored")
}

// A delivery whose last allowed attempt never came back is closed as failed, not sent again.
func TestExpiredLeaseAtAttemptLimitIsFailed(t *testing.T) {
	db := mongoTestDB(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	expired := now.Add(-time.Second)
	webhookID := primitive.NewObjectID()
	// The previous attempt asked for a retry, so the webhook shows "retrying" until this one closes.
	_, err := db.Collection(webhooksCollection).InsertOne(ctx, bson.M{
		"_id": webhookID, "last_delivery": LastDelivery{Status: statusRetrying, At: now.Add(-time.Hour)},
	})
	require.NoError(t, err)
	delivery := &Delivery{
		ID: primitive.NewObjectID(), WebhookID: webhookID, AppID: primitive.NewObjectID(),
		Event: EventVersionPublished, Payload: "{}", Status: StatusDelivering, Attempts: maxAttempts,
		LeaseUntil: &expired, AttemptLog: []Attempt{}, CreatedAt: now,
	}
	_, err = db.Collection(deliveriesCollection).InsertOne(ctx, delivery)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.Collection(deliveriesCollection).DeleteOne(ctx, bson.M{"_id": delivery.ID})
		_, _ = db.Collection(webhooksCollection).DeleteOne(ctx, bson.M{"_id": webhookID})
	})

	for i := 0; i < 100; i++ {
		claimed, err := claimDelivery(ctx, db, now)
		require.NoError(t, err)
		if claimed == nil {
			break
		}
		require.NotEqual(t, delivery.ID, claimed.ID, "claimed past the attempt limit")
	}

	require.NoError(t, failAbandoned(ctx, db, now))
	var stored Delivery
	require.NoError(t, db.Collection(deliveriesCollection).FindOne(ctx, bson.M{"_id": delivery.ID}).Decode(&stored))
	assert.Equal(t, StatusFailed, stored.Status)
	assert.Equal(t, maxAttempts, stored.Attempts)
	assert.Nil(t, stored.LeaseUntil)
	assert.NotNil(t, stored.FinishedAt)
	assert.NotNil(t, stored.ExpireAt)
	require.Len(t, stored.AttemptLog, 1)
	assert.Contains(t, stored.AttemptLog[0].Error, "outcome is unknown")
	assert.True(t, stored.AttemptLog[0].At.Equal(expired.Add(-leaseDuration)), "logged when the attempt was claimed")

	var hook Webhook
	require.NoError(t, db.Collection(webhooksCollection).FindOne(ctx, bson.M{"_id": webhookID}).Decode(&hook))
	require.NotNil(t, hook.LastDelivery)
	assert.Equal(t, StatusFailed, hook.LastDelivery.Status)
}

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

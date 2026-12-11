package artifacts

import (
	"context"
	"net/http"
	"testing"
	"time"

	"faynoSync/server/model"
	"faynoSync/server/webhooks"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// To verify: In PostDeleteArtifacts pass appID (the version document id) to emitTufTaskFailed
// instead of appDoc.AppID; no delivery is queued for the app's webhook.
func TestPostDeleteArtifacts_RemovalFailureQueuesWebhookForTheApp(t *testing.T) {
	db := mongoTestDB(t)
	ctx := context.Background()
	appID, versionID := primitive.NewObjectID(), primitive.NewObjectID()
	owner := "test-owner-delete-webhook-" + appID.Hex()
	appName := "TestAppDeleteWebhook"
	appsColl := db.Collection("apps")
	metaColl := db.Collection("apps_meta")
	_, err := appsColl.InsertOne(ctx, bson.M{
		"_id":     versionID,
		"app_id":  appID,
		"version": "1.0.0",
		"owner":   owner,
		"artifacts": []model.Artifact{
			{Link: "http://api.example.com/download?key=app%2Fv1%2Ffile.bin", Hashes: map[string]string{"sha256": "abc"}, Length: 100, TufSigned: true},
		},
	})
	require.NoError(t, err)
	_, err = metaColl.InsertOne(ctx, bson.M{"_id": appID, "owner": owner, "app_name": appName})
	require.NoError(t, err)

	oldKey := viper.GetString(webhooks.EnvSecretsKey)
	viper.Set(webhooks.EnvSecretsKey, "test-secrets-encryption-key-0123456789")
	t.Cleanup(func() { viper.Set(webhooks.EnvSecretsKey, oldKey) })

	now := time.Now().UTC()
	hook := &webhooks.Webhook{
		ID: primitive.NewObjectID(), AppID: appID, Owner: owner, Name: "tuf", URL: "https://example.com/hook",
		Format: webhooks.FormatGeneric, Events: []string{webhooks.EventTufPublishFailed}, Enabled: true,
		CreatedBy: owner, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, webhooks.InsertWebhook(ctx, db, hook))
	t.Cleanup(func() {
		_, _ = appsColl.DeleteMany(ctx, bson.M{"owner": owner})
		_, _ = metaColl.DeleteMany(ctx, bson.M{"owner": owner})
		_ = webhooks.DeleteWebhook(ctx, db, hook.ID)
	})

	// A cancelled context lets Emit queue deliveries while the dispatcher claims none,
	// so this test never touches deliveries of other tests sharing the database.
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	webhooks.Start(stopped, db, nil, nil)

	oldAPI := viper.GetViper().GetString("API_URL")
	viper.GetViper().Set("API_URL", "http://api.example.com")
	defer viper.GetViper().Set("API_URL", oldAPI)

	payload := DeleteArtifactsPayload{
		AppID:             versionID.Hex(),
		AppName:           appName,
		Version:           "1.0.0",
		ArtifactsToDelete: []string{"0"},
	}
	c, w := makePostDeleteArtifactsContext(owner, payload)
	mr := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	// No bootstrap state, so RemoveArtifacts fails.
	PostDeleteArtifacts(c, redisClient, db)
	require.Equal(t, http.StatusAccepted, w.Code)

	deliveries := db.Collection("webhook_deliveries")
	filter := bson.M{"webhook_id": hook.ID, "event": webhooks.EventTufPublishFailed}
	var delivery webhooks.Delivery
	require.Eventually(t, func() bool {
		return deliveries.FindOne(ctx, filter).Decode(&delivery) == nil
	}, 5*time.Second, 20*time.Millisecond, "removal failure is queued for the app's webhook")
	assert.Equal(t, appID, delivery.AppID)
	assert.Contains(t, delivery.Payload, `"task":"remove_artifacts"`)
	assert.Contains(t, delivery.Payload, `"id":"`+appID.Hex()+`"`)
}

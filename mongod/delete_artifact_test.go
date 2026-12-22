package mongod

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/event"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// racingRepository runs change right before the repository's first update of apps, after everything it read.
func racingRepository(t *testing.T, change func(apps *mongo.Collection)) (*appRepository, *mongo.Collection) {
	t.Helper()
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	plain, configDB := ConnectToDatabase(mongoURL)
	t.Cleanup(func() { _ = plain.Disconnect(context.Background()) })
	apps := plain.Database(configDB.Database).Collection("apps")
	var once sync.Once
	monitor := &event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
		if coll, _ := e.Command.Lookup(e.CommandName).StringValueOK(); e.CommandName == "update" && coll == "apps" {
			once.Do(func() { change(apps) })
		}
	}}
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(mongoURL).SetMonitor(monitor))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	return NewAppRepository(&configDB, client).(*appRepository), apps
}

// To verify: In DeleteSpecificArtifactOfApp $set the remaining artifacts instead of pullArtifactLinks; "artifact
// uploaded" fails (c lost). In pullArtifactLinks return true regardless of MatchedCount; "version deleted" fails.
func TestDeleteSpecificArtifactOfApp_VersionChangedMeanwhile(t *testing.T) {
	ctx := context.Background()
	versionID, appID := primitive.NewObjectID(), primitive.NewObjectID()
	owner := "race" + appID.Hex()[16:]
	for _, tc := range []struct {
		name      string
		change    func(apps *mongo.Collection) error
		wantOK    bool
		wantLinks []string
		wantLeft  []string
	}{
		{"artifact uploaded", func(apps *mongo.Collection) error {
			_, err := apps.UpdateOne(ctx, bson.M{"_id": versionID}, bson.M{"$push": bson.M{"artifacts": bson.M{"link": "c"}}})
			return err
		}, true, []string{"a"}, []string{"b", "c"}},
		{"version deleted", func(apps *mongo.Collection) error {
			_, err := apps.DeleteOne(ctx, bson.M{"_id": versionID})
			return err
		}, false, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raced := false
			repo, apps := racingRepository(t, func(apps *mongo.Collection) {
				raced = true
				assert.NoError(t, tc.change(apps))
			})
			meta := apps.Database().Collection("apps_meta")
			t.Cleanup(func() {
				_, _ = apps.DeleteOne(ctx, bson.M{"_id": versionID})
				_, _ = meta.DeleteOne(ctx, bson.M{"_id": appID})
			})
			_, err := meta.InsertOne(ctx, bson.M{"_id": appID, "app_name": owner, "owner": owner})
			require.NoError(t, err)
			_, err = apps.InsertOne(ctx, bson.M{"_id": versionID, "app_id": appID, "owner": owner, "version": "1.0.0",
				"artifacts": bson.A{bson.M{"link": "a"}, bson.M{"link": "b"}}})
			require.NoError(t, err)

			links, ok, err := repo.DeleteSpecificArtifactOfApp(versionID, map[string]interface{}{
				"app_name": owner, "version": "1.0.0", "artifacts_to_delete": []string{"0"},
			}, ctx, owner)
			require.NoError(t, err)
			require.True(t, raced)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantLinks, links)

			var stored struct {
				Artifacts []struct {
					Link string `bson:"link"`
				} `bson:"artifacts"`
			}
			if tc.wantLeft != nil {
				require.NoError(t, apps.FindOne(ctx, bson.M{"_id": versionID}).Decode(&stored))
			}
			var left []string
			for _, artifact := range stored.Artifacts {
				left = append(left, artifact.Link)
			}
			assert.Equal(t, tc.wantLeft, left)
		})
	}
}

// getMeta reports every error as "not found", so a failed app lookup used to answer 200 with a false result.
// To verify: In DeleteSpecificArtifactOfApp look the app up with getMeta and return false, nil on its error; test will fail.
func TestDeleteSpecificArtifactOfApp_AppLookupErrorIsReturned(t *testing.T) {
	repo, _ := racingRepository(t, func(*mongo.Collection) {})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, ok, err := repo.DeleteSpecificArtifactOfApp(primitive.NewObjectID(), map[string]interface{}{
		"app_name": "anyapp", "version": "1.0.0", "artifacts_to_delete": []string{"0"},
	}, ctx, "anyowner")
	require.Error(t, err)
	assert.False(t, ok)
}

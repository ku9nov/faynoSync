package create

import (
	"context"
	"os"
	"testing"
	"time"

	"faynoSync/mongod"
	"faynoSync/server/model"
	"faynoSync/server/utils"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// Sparkle archives and velopack packages are keyed without version or channel, so a later
// version reusing a file name would overwrite the bytes another version's record describes.
// To verify: In findArtifactConflict skip findKeyOfOtherVersion; the archive cases will fail (no conflict).
func TestPlanUploadPlacements_KeyHeldByOtherVersion(t *testing.T) {
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	client, configDB := mongod.ConnectToDatabase(mongoURL)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	db := client.Database(configDB.Database)
	repo := mongod.NewAppRepository(&configDB, client)
	owner := "keyconf" + primitive.NewObjectID().Hex()[16:]
	ctx := utils.WithPrincipal(context.Background(), utils.Principal{Type: utils.PrincipalAdmin, Username: owner})
	t.Cleanup(func() {
		for _, coll := range []string{"apps_meta", "apps"} {
			_, _ = db.Collection(coll).DeleteMany(context.Background(), bson.M{"owner": owner})
		}
	})

	nightlyID, err := repo.CreateChannel("nightly", owner, ctx)
	require.NoError(t, err)
	_, err = repo.CreateChannel("stable", owner, ctx)
	require.NoError(t, err)
	platformID, err := repo.CreatePlatform("macos", []model.Updater{{Type: "sparkle", Default: true}, {Type: "velopack"}}, owner, ctx)
	require.NoError(t, err)
	archID, err := repo.CreateArch("arm64", owner, ctx)
	require.NoError(t, err)

	env := viper.New()
	env.Set("API_URL", "http://api.invalid")
	env.Set("S3_BUCKET_NAME_PRIVATE", "private")

	query := func(appName, updater, version, channel string) map[string]interface{} {
		return map[string]interface{}{
			"app_name": appName, "version": version, "channel": channel,
			"platform": "macos", "arch": "arm64", "updater": updater,
		}
	}
	// storeVersion records files the way a private upload does: the key in s3_key, feeds flagged.
	storeVersion := func(t *testing.T, appID primitive.ObjectID, appName, updater, version string, feeds map[string]bool, files ...string) {
		t.Helper()
		artifacts := bson.A{}
		for _, name := range files {
			placement := utils.BuildObjectPlacement(query(appName, updater, version, "nightly"), owner, name, env, true)
			artifacts = append(artifacts, bson.M{
				"link": placement.DownloadLink, "s3_key": placement.Key, "platform": platformID, "arch": archID,
				"package": placement.Extension, "is_feed": feeds[name],
			})
		}
		_, err := db.Collection("apps").InsertOne(context.Background(), bson.M{
			"_id": primitive.NewObjectID(), "app_id": appID, "owner": owner, "version": version,
			"channel_id": nightlyID, "published": true, "updated_at": time.Now(), "artifacts": artifacts,
		})
		require.NoError(t, err)
	}

	cases := []struct {
		name, updater, channel string
		stored, feeds          []string
		upload                 []string
		conflict               string
	}{
		{
			name: "sparkle archive reused by a version of another channel", updater: "sparkle", channel: "stable",
			stored: []string{"App.zip", "appcast.nightly.xml"}, feeds: []string{"appcast.nightly.xml"},
			upload:   []string{"App.zip", "appcast.stable.xml"},
			conflict: "App.zip is already stored for version 1.0.0",
		},
		{
			name: "key check runs when the channel has no metadata document", updater: "sparkle", channel: "beta",
			stored: []string{"App.zip", "appcast.nightly.xml"}, feeds: []string{"appcast.nightly.xml"},
			upload:   []string{"App.zip", "appcast.beta.xml"},
			conflict: "App.zip is already stored for version 1.0.0",
		},
		{
			name: "sparkle appcast shared by the versions of a channel", updater: "sparkle", channel: "nightly",
			stored: []string{"App-1.0.0.zip", "appcast.nightly.xml"}, feeds: []string{"appcast.nightly.xml"},
			upload: []string{"App-2.0.0.zip", "appcast.nightly.xml"},
		},
		{
			name: "velopack package reused by another version", updater: "velopack", channel: "nightly",
			stored: []string{"App-full.nupkg", "releases.nightly.json"}, feeds: []string{"releases.nightly.json"},
			upload:   []string{"App-full.nupkg", "releases.nightly.json"},
			conflict: "App-full.nupkg is already stored for version 1.0.0",
		},
		{
			name: "velopack versioned packages and shared feed", updater: "velopack", channel: "nightly",
			stored: []string{"App-1.0.0-full.nupkg", "releases.nightly.json"}, feeds: []string{"releases.nightly.json"},
			upload: []string{"App-2.0.0-full.nupkg", "releases.nightly.json"},
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			appName := owner + string(rune('a'+i))
			id, err := repo.CreateApp(appName, "", "", true, "", false, false, false, owner, ctx)
			require.NoError(t, err)
			feeds := map[string]bool{}
			for _, f := range tc.feeds {
				feeds[f] = true
			}
			storeVersion(t, id.(primitive.ObjectID), appName, tc.updater, "1.0.0", feeds, tc.stored...)

			_, requestConflict, storedConflict, err := PlanUploadPlacements(context.Background(), db, owner, query(appName, tc.updater, "2.0.0", tc.channel), tc.upload, env, true, false)
			require.NoError(t, err)
			assert.Empty(t, requestConflict)
			if tc.conflict == "" {
				assert.Empty(t, storedConflict)
			} else {
				assert.Contains(t, storedConflict, tc.conflict)
			}
		})
	}
}

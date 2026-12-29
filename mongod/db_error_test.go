package mongod

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"faynoSync/server/utils"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/event"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type commandMatch func(command string, body bson.Raw) bool

func findBy(field string) commandMatch {
	return func(command string, body bson.Raw) bool {
		_, err := body.LookupErr("filter", field)
		return command == "find" && err == nil
	}
}

// interruptedRepository runs on a database of its own. The context from breakAt is cancelled when the matching
// command is about to be sent, so that command fails and the ones before it do not.
func interruptedRepository(t *testing.T) (repo *appRepository, database *mongo.Database, breakAt func(commandMatch) (context.Context, func() bool)) {
	t.Helper()
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	var onCommand atomic.Pointer[func(string, bson.Raw)]
	monitor := &event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
		if f := onCommand.Load(); f != nil {
			(*f)(e.CommandName, e.Command)
		}
	}}
	plain, configDB := ConnectToDatabase(mongoURL)
	configDB.Database = "db_error_" + primitive.NewObjectID().Hex()
	t.Cleanup(func() {
		_ = plain.Database(configDB.Database).Drop(context.Background())
		_ = plain.Disconnect(context.Background())
	})
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI(mongoURL).SetMonitor(monitor))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })

	breakAt = func(match commandMatch) (context.Context, func() bool) {
		ctx, cancel := context.WithCancel(adminContext())
		var reached atomic.Bool
		f := func(command string, body bson.Raw) {
			if match(command, body) {
				reached.Store(true)
				cancel()
			}
		}
		onCommand.Store(&f)
		return ctx, reached.Load
	}
	return NewAppRepository(&configDB, client).(*appRepository), plain.Database(configDB.Database), breakAt
}

const dbErrorOwner = "dberrorowner"

func adminContext() context.Context {
	return utils.WithPrincipal(context.Background(), utils.Principal{Type: utils.PrincipalAdmin, Username: dbErrorOwner})
}

// seedVersions stores 1.0.0 ... 1.0.<required-1> as required intermediates and 2.0.0 as the latest version.
func seedVersions(t *testing.T, database *mongo.Database, required int) {
	t.Helper()
	appID, channelID, platformID, archID := primitive.NewObjectID(), primitive.NewObjectID(), primitive.NewObjectID(), primitive.NewObjectID()
	_, err := database.Collection("apps_meta").InsertMany(context.Background(), []any{
		bson.M{"_id": appID, "app_name": "app", "owner": dbErrorOwner},
		bson.M{"_id": channelID, "channel_name": "stable", "owner": dbErrorOwner},
		bson.M{"_id": platformID, "platform_name": "linux", "owner": dbErrorOwner},
		bson.M{"_id": archID, "arch_id": "x64", "owner": dbErrorOwner},
	})
	require.NoError(t, err)
	version := func(name string, intermediate bool) any {
		return bson.M{
			"app_id": appID, "version": name, "channel_id": channelID, "published": true, "required_intermediate": intermediate, "owner": dbErrorOwner,
			"artifacts": []bson.M{{"link": "https://s3/" + name, "platform": platformID, "arch": archID, "package": ".zip"}},
		}
	}
	versions := []any{version("2.0.0", false)}
	for i := range required {
		versions = append(versions, version(fmt.Sprintf("1.0.%d", i), true))
	}
	_, err = database.Collection("apps").InsertMany(context.Background(), versions)
	require.NoError(t, err)
}

// A failed lookup must not read as "no version is required": the client would skip the required one.
// To verify: In CheckLatestVersion go on after an error of CheckRequiredMigrationStep or of the FindOne below it; its
// case fails (2.0.0 offered). In CheckRequiredMigrationStep drop the cursor.Err check; "second batch" fails.
func TestCheckLatestVersion_RequiredIntermediateLookupFails(t *testing.T) {
	repo, database, breakAt := interruptedRepository(t)
	seedVersions(t, database, 102) // The first batch of a cursor holds 101 documents.
	check := func(ctx context.Context) (CheckResult, error) {
		return repo.CheckLatestVersion("app", "0.9.0", "stable", "linux", "x64", ctx, dbErrorOwner)
	}

	result, err := check(adminContext())
	require.NoError(t, err)
	assert.True(t, result.IsRequiredIntermediate)
	assert.Equal(t, "https://s3/1.0.0", result.Artifacts[0].Link)

	for name, match := range map[string]commandMatch{
		"search for required versions": findBy("required_intermediate"),
		"required version itself":      findBy("version"),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, reached := breakAt(match)
			result, err := check(ctx)
			require.True(t, reached(), "the command was not sent")
			assert.ErrorIs(t, err, context.Canceled)
			assert.Empty(t, result.Artifacts)
		})
	}
	t.Run("second batch of the search", func(t *testing.T) {
		ctx, reached := breakAt(func(command string, _ bson.Raw) bool { return command == "getMore" })
		step, err := repo.RequiredIntermediateStep(ctx, dbErrorOwner, "app", "stable", "linux", "x64", "0.9.0", "2.0.0")
		require.True(t, reached(), "the command was not sent")
		assert.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, step)
	})
}

// To verify: In GetAppByName return clientErrorf for every error of the filter lookups; the case fails (says "not found").
func TestGetAppByName_FilterLookup(t *testing.T) {
	repo, database, breakAt := interruptedRepository(t)
	seedVersions(t, database, 1)

	for key, field := range map[string]string{"channel": "channel_name", "platform": "platform_name", "arch": "arch_id"} {
		t.Run(key, func(t *testing.T) {
			var clientErr *ClientError
			_, err := repo.GetAppByName("app", adminContext(), 1, 9, dbErrorOwner, map[string]interface{}{key: "nosuch"})
			require.ErrorAs(t, err, &clientErr)
			assert.Equal(t, key+" not found in apps_meta collection", clientErr.Message)

			ctx, reached := breakAt(findBy(field))
			_, err = repo.GetAppByName("app", ctx, 1, 9, dbErrorOwner, map[string]interface{}{key: "nosuch"})
			require.True(t, reached(), "the command was not sent")
			assert.ErrorIs(t, err, context.Canceled)
			assert.NotErrorAs(t, err, &clientErr)
		})
	}
}

// To verify: In DeleteDocument go on to DeleteOne after any error of the related items lookup; test will fail (channel deleted).
func TestDeleteChannel_RelatedItemsLookupFails_NothingDeleted(t *testing.T) {
	repo, database, _ := interruptedRepository(t)
	ctx := adminContext()
	created, err := repo.CreateChannel("stable", dbErrorOwner, ctx)
	require.NoError(t, err)
	id := created.(primitive.ObjectID)

	// Cancelling would stop DeleteOne as well. This view fails every read of "apps" and nothing else.
	_, err = database.Collection("source").InsertOne(ctx, bson.M{"zero": 0})
	require.NoError(t, err)
	require.NoError(t, database.CreateView(ctx, "apps", "source", mongo.Pipeline{
		{{Key: "$addFields", Value: bson.M{"channel_id": bson.M{"$divide": bson.A{1, "$zero"}}}}},
	}))

	deleted, err := repo.DeleteChannel(id, dbErrorOwner, ctx)
	require.Error(t, err)
	assert.Zero(t, deleted)
	var clientErr *ClientError
	assert.NotErrorAs(t, err, &clientErr)
	count, err := database.Collection("apps_meta").CountDocuments(ctx, bson.M{"_id": id})
	require.NoError(t, err)
	assert.Equal(t, int64(1), count, "the channel must stay")

	require.NoError(t, database.Collection("apps").Drop(ctx))
	deleted, err = repo.DeleteChannel(id, dbErrorOwner, ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), deleted)
}

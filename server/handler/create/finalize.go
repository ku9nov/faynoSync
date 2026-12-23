package create

import (
	"context"
	db "faynoSync/mongod"
	"faynoSync/server/handler/info"
	"faynoSync/server/model"
	"faynoSync/server/utils"
	"faynoSync/server/utils/updaters/sparkle"
	"faynoSync/server/utils/updaters/velopack"
	"faynoSync/server/webhooks"
	"fmt"

	"github.com/go-redis/redis/v8"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

// FinalizeUpload runs the steps that follow a stored artifact: cache invalidation and
// the feed regeneration for the tuple it belongs to. It needs the file names, not the
// files, so a flow that never holds the bytes can finish an upload the same way.
func FinalizeUpload(
	ctx context.Context,
	database *mongo.Database,
	rdb *redis.Client,
	performanceMode bool,
	ctxQueryMap map[string]interface{},
	owner string,
	appName string,
	fileNames []string,
	checkAppVisibility bool,
	env *viper.Viper,
) {
	ctx, cancel := utils.DetachedContext(ctx)
	defer cancel()

	InvalidatePublishCaches(
		ctx,
		ctxQueryMap,
		database,
		rdb,
		performanceMode,
		owner,
		appName,
		env,
		"Uploaded app",
	)

	// An upload adds one artifact for one (channel, platform, arch), so only that
	// tuple's feed changes - regenerate just it, not every feed of the app.
	uploadTuples := info.TupleFromContext(ctxQueryMap)

	if updater, _ := ctxQueryMap["updater"].(string); updater == velopack.UpdaterType {
		CopyVelopackInstallersToDefault(ctx, ctxQueryMap, owner, fileNames, checkAppVisibility, env)
		info.MaterializeVelopackForTuplesOrFull(ctx, database, env, owner, appName, uploadTuples, checkAppVisibility)
	}

	if updater, _ := ctxQueryMap["updater"].(string); updater == sparkle.UpdaterType {
		info.MaterializeSparkleForTuplesOrFull(ctx, database, env, owner, appName, uploadTuples, checkAppVisibility)
	}
}

// EmitVersionEvent queues a webhook event describing the version as it is stored when the
// event is built, so it describes what was persisted, not what was requested.
func EmitVersionEvent(repository db.AppRepository, appID, versionID primitive.ObjectID, event, actor string) {
	webhooks.EmitVersion(appID, versionID, event, actor, versionEventData(repository, versionID, event))
}

func EmitVersionEventByAppName(repository db.AppRepository, owner, appName string, versionID primitive.ObjectID, event, actor string) {
	webhooks.EmitVersionByAppName(owner, appName, versionID, event, actor, versionEventData(repository, versionID, event))
}

func versionEventData(repository db.AppRepository, versionID primitive.ObjectID, event string) webhooks.DataFunc {
	return func(ctx context.Context) (any, error) {
		versions, err := repository.FetchAppByID(versionID, ctx)
		if err != nil {
			return nil, err
		}
		if len(versions) == 0 {
			return nil, fmt.Errorf("version %s not found", versionID.Hex())
		}
		return webhooks.VersionEventData(versions[0], event), nil
	}
}

func insertedPublishedVersion(results []interface{}) (model.SpecificApp, bool) {
	if len(results) == 0 {
		return model.SpecificApp{}, false
	}
	appData, ok := results[0].(model.SpecificApp)
	return appData, ok && appData.Inserted && appData.Published
}

// emitUploadEvents is deferred by the upload handlers: the files stored before a later one
// fails stay stored, and a version the first file created as published is live, even though
// the request answers with an error.
func emitUploadEvents(repository db.AppRepository, results []interface{}, actor string) {
	if len(results) == 0 {
		return
	}
	appData, ok := results[0].(model.SpecificApp)
	if !ok {
		return
	}
	EmitVersionEvent(repository, appData.AppID, appData.ID, webhooks.EventVersionUploaded, actor)
	if _, published := insertedPublishedVersion(results); published {
		EmitVersionEvent(repository, appData.AppID, appData.ID, webhooks.EventVersionPublished, actor)
	}
}

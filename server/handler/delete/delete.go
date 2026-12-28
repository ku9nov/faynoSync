package delete

import (
	"context"
	"errors"
	db "faynoSync/mongod"
	"faynoSync/server/handler/apierr"
	"faynoSync/server/handler/create"
	"faynoSync/server/handler/info"
	"faynoSync/server/model"
	"faynoSync/server/utils"
	"faynoSync/server/webhooks"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

const defaultMaxBulkDeleteVersions = 10

func hasVelopackLink(links []string) bool {
	for _, l := range links {
		if strings.Contains(l, "velopack/") || strings.Contains(l, "velopack%2F") {
			return true
		}
	}
	return false
}

func hasSparkleLink(links []string) bool {
	for _, l := range links {
		if strings.Contains(l, "sparkle/") || strings.Contains(l, "sparkle%2F") {
			return true
		}
	}
	return false
}

// The handler's db parameter shadows the mongod package, so the check lives out here.
func isArtifactDeleteRefused(err error) bool {
	return errors.Is(err, db.ErrPrivateFeedArtifactDelete) || errors.Is(err, db.ErrSignedArtifactDelete)
}

func isArtifactIndexOutOfRange(err error) bool {
	return errors.Is(err, db.ErrArtifactIndexOutOfRange)
}

type versionTuplesFunc func(context.Context, *mongo.Database, primitive.ObjectID) ([]info.FeedTuple, error)

func versionsFeedTuples(ctx context.Context, database *mongo.Database, ids []primitive.ObjectID, tuplesOf versionTuplesFunc) ([]info.FeedTuple, error) {
	var tuples []info.FeedTuple
	for _, id := range ids {
		found, err := tuplesOf(ctx, database, id)
		if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
			return nil, fmt.Errorf("version %s: %w", id.Hex(), err)
		}
		tuples = append(tuples, found...)
	}
	return tuples, nil
}

func deleteLinksFromStorage(links []string, private bool, env *viper.Viper) []string {
	var failed []string
	keys := make([]string, 0, len(links))
	linksByKey := make(map[string]string, len(links))

	for _, link := range links {
		subLink, err := utils.ExtractS3Key(link, private, env)
		if err != nil {
			logrus.Errorf("Failed to extract storage key from link '%s': %v", link, err)
			failed = append(failed, link)
			continue
		}
		keys = append(keys, subLink)
		linksByKey[subLink] = link
	}

	for _, failedKey := range utils.DeleteManyFromS3(keys, env, private) {
		failed = append(failed, linksByKey[failedKey])
	}

	return failed
}

func maxBulkDeleteVersions(env *viper.Viper) int {
	limit := env.GetInt("MAX_BULK_DELETE_VERSIONS")
	if limit <= 0 {
		return defaultMaxBulkDeleteVersions
	}
	return limit
}

// parseVersionIDs keeps the request order and drops repeated ids, so the same
// version is never counted twice. On failure it also returns the offending id.
func parseVersionIDs(rawIDs []string) ([]primitive.ObjectID, string, error) {
	ids := make([]primitive.ObjectID, 0, len(rawIDs))
	seen := make(map[primitive.ObjectID]struct{}, len(rawIDs))

	for _, rawID := range rawIDs {
		objID, err := primitive.ObjectIDFromHex(rawID)
		if err != nil {
			return nil, rawID, err
		}
		if _, duplicate := seen[objID]; duplicate {
			continue
		}
		seen[objID] = struct{}{}
		ids = append(ids, objID)
	}

	return ids, "", nil
}

// Without the records, the TUF unsign can no longer find the targets to take out of the metadata.
func respondOnSignedVersions(c *gin.Context, versions []*model.SpecificAppWithoutIDs) bool {
	var signed []string
	for _, version := range versions {
		for _, artifact := range version.Artifacts {
			if artifact.TufSigned {
				signed = append(signed, version.Version)
				break
			}
		}
	}
	if len(signed) == 0 {
		return false
	}
	c.JSON(http.StatusConflict, gin.H{
		"error":   db.ErrSignedArtifactDelete.Error(),
		"details": "signed versions: " + strings.Join(signed, ", "),
	})
	return true
}

// respondOnMissingVersions answers a request that names at least one version the
// owner cannot delete. Nothing is deleted in that case, not even the valid ids.
func respondOnMissingVersions(
	c *gin.Context,
	ctx context.Context,
	repository db.AppRepository,
	ids []primitive.ObjectID,
	versions []*model.SpecificAppWithoutIDs,
	singleMode bool,
) {
	found := make(map[primitive.ObjectID]struct{}, len(versions))
	for _, version := range versions {
		found[version.ID] = struct{}{}
	}

	var missing []primitive.ObjectID
	for _, id := range ids {
		if _, ok := found[id]; !ok {
			missing = append(missing, id)
		}
	}

	owners, err := repository.FetchVersionOwners(missing, ctx)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check versions of app", "details": "internal server error"})
		return
	}

	var notFound, forbidden []string
	for _, id := range missing {
		if _, exists := owners[id]; exists {
			forbidden = append(forbidden, id.Hex())
			continue
		}
		notFound = append(notFound, id.Hex())
	}

	if singleMode {
		details := fmt.Sprintf("no app found with ID %s", missing[0])
		if len(forbidden) > 0 {
			details = "you don't have permission to delete this item"
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete specific version of app", "details": details})
		return
	}

	if len(forbidden) > 0 {
		response := gin.H{"error": "you don't have permission to delete these items", "forbidden": forbidden}
		if len(notFound) > 0 {
			response["not_found"] = notFound
		}
		c.JSON(http.StatusForbidden, response)
		return
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "some of the requested versions do not exist", "not_found": notFound})
}

func DeleteSpecificVersionOfApp(c *gin.Context, repository db.AppRepository, db *mongo.Database, rdb *redis.Client, performanceMode bool) {
	env := viper.GetViper()
	ctx, ctxErr := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer ctxErr()
	username, err := utils.GetUsernameFromContext(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	// Versions are owned by the admin behind a team user, the same way an upload
	// stores them.
	owner, err := utils.ResolveRequestOwner(ctx, username, db)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve owner"})
		return
	}

	rawIDs := c.QueryArray("id")
	if len(rawIDs) == 0 {
		// Keeps the answer to a request without an id what it always was.
		rawIDs = []string{c.Query("id")}
	}
	// A single id keeps the original response and error contract of this endpoint.
	singleMode := len(rawIDs) == 1

	if limit := maxBulkDeleteVersions(env); len(rawIDs) > limit {
		c.JSON(http.StatusBadRequest, gin.H{"error": "too many versions requested", "limit": limit, "requested": len(rawIDs)})
		return
	}

	ids, invalidID, err := parseVersionIDs(rawIDs)
	if err != nil {
		if singleMode {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid version id", "id": invalidID, "details": err.Error()})
		return
	}

	// App, channel, version and artifact links are only resolvable while the
	// documents are still there, and they are what the cleanup below runs on.
	versions, err := repository.FetchVersionsByIDs(ids, owner, ctx)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to fetch versions of app", "details": "internal server error"})
		return
	}

	if len(versions) != len(ids) {
		respondOnMissingVersions(c, ctx, repository, ids, versions, singleMode)
		return
	}

	var appNames, channels, links []string
	seenAppNames := make(map[string]struct{}, 1)
	seenChannels := make(map[string]struct{}, len(versions))
	for _, version := range versions {
		if _, ok := seenAppNames[version.AppName]; !ok {
			seenAppNames[version.AppName] = struct{}{}
			appNames = append(appNames, version.AppName)
		}
		if _, ok := seenChannels[version.Channel]; !ok {
			seenChannels[version.Channel] = struct{}{}
			channels = append(channels, version.Channel)
		}
		for _, artifact := range version.Artifacts {
			if artifact.Link == "" {
				continue
			}
			links = append(links, artifact.Link)
		}
	}

	// One application per request: visibility, feeds and cache invalidation are
	// all per application, and a mixed request hides what is really being erased.
	if len(appNames) > 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "all versions must belong to the same application", "apps": appNames})
		return
	}
	appName := appNames[0]

	if err := utils.EnsureTeamUserAppAccess(ctx, appName, db); err != nil {
		logrus.Error(err)
		utils.RespondTeamAccessError(c, err)
		return
	}

	if respondOnSignedVersions(c, versions) {
		return
	}

	// Resolved before the delete: app-wide discovery afterwards misses a feed whose last version is gone.
	var velopackTuples, sparkleTuples []info.FeedTuple
	if hasVelopackLink(links) {
		if velopackTuples, err = versionsFeedTuples(ctx, db, ids, info.VelopackVersionTuples); err != nil {
			logrus.Errorf("failed to resolve velopack feeds of app %s: %v", appName, err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve the version's feeds"})
			return
		}
	}
	if hasSparkleLink(links) {
		if sparkleTuples, err = versionsFeedTuples(ctx, db, ids, info.SparkleVersionTuples); err != nil {
			logrus.Errorf("failed to resolve sparkle feeds of app %s: %v", appName, err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve the version's feeds"})
			return
		}
	}

	//request on repository
	result, err := repository.DeleteVersionsByIDs(ids, owner, ctx)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete specific version of app", "details": "internal server error"})
		return
	}
	logrus.Infof("Deleted %d version(s) of app %s requested by %s", result, appName, owner)

	if result > 0 {
		for _, version := range versions {
			snapshot := webhooks.VersionData{Version: webhooks.VersionPayloadFrom(version)}
			webhooks.EmitVersionByAppName(owner, appName, version.ID, webhooks.EventVersionDeleted, username, func(context.Context) (any, error) {
				return snapshot, nil
			})
		}
	}

	checkAppVisibility, err := utils.CheckPrivate(appName, owner, db, c)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check private"})
		return
	}

	// The documents are already gone, so storage failures must not abort the rest
	// of the cleanup - report the leftovers instead.
	failedLinks := deleteLinksFromStorage(links, checkAppVisibility, env)

	cleanupCtx, cancelCleanup := utils.DetachedContext(c.Request.Context())
	defer cancelCleanup()

	create.InvalidateAppCaches(cleanupCtx, db, rdb, performanceMode, owner, appName, channels, env)

	if hasVelopackLink(links) {
		info.MaterializeVelopackForTuplesOrFull(cleanupCtx, db, env, owner, appName, velopackTuples, checkAppVisibility)
	}

	if hasSparkleLink(links) {
		info.MaterializeSparkleForTuplesOrFull(cleanupCtx, db, env, owner, appName, sparkleTuples, checkAppVisibility)
	}

	response := gin.H{"deleteSpecificAppResult.DeletedCount": result}
	if !singleMode {
		deleted := make([]gin.H, 0, len(versions))
		for _, version := range versions {
			deleted = append(deleted, gin.H{"id": version.ID.Hex(), "version": version.Version, "channel": version.Channel})
		}
		response["app_name"] = appName
		response["deleted"] = deleted
	}
	if len(failedLinks) > 0 {
		logrus.Errorf("Failed to delete %d artifact(s) from storage after removing %d version(s) of %s", len(failedLinks), result, appName)
		response["orphaned_links"] = failedLinks
	}
	c.JSON(http.StatusOK, response)
}

func DeleteSpecificArtifactOfApp(c *gin.Context, repository db.AppRepository, db *mongo.Database, rdb *redis.Client, performanceMode bool) {
	env := viper.GetViper()
	username, err := utils.GetUsernameFromContext(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	owner, err := utils.ResolveRequestOwner(c.Request.Context(), username, db)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve owner"})
		return
	}

	ctxQueryMap, err := utils.ValidateUpdateParams(c, db, owner)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := utils.EnsureTeamUserAppAccess(c.Request.Context(), ctxQueryMap["app_name"].(string), db); err != nil {
		logrus.Error(err)
		utils.RespondTeamAccessError(c, err)
		return
	}

	// Convert string to ObjectID
	objID, err := primitive.ObjectIDFromHex(ctxQueryMap["id"].(string))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	delete(ctxQueryMap, "id")
	// Resolved before the delete: the dashboard omits the channel, and the version may be gone afterwards.
	cacheChannel, _ := ctxQueryMap["channel"].(string)
	if cacheChannel == "" {
		if cacheChannel, err = utils.VersionChannelName(c.Request.Context(), db, objID, owner); err != nil {
			logrus.Errorf("failed to resolve channel of version %s for cache invalidation: %v", objID.Hex(), err)
		}
	}
	// Deleting one artifact only changes its own (channel, platform, arch) feed. The tuples come
	// from the stored version while it still lists the artifact: the request's names are not
	// checked against it, and app-wide discovery after the delete would miss a feed whose last
	// package this was.
	velopackTuples, err := info.VelopackVersionTuples(c.Request.Context(), db, objID)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		logrus.Errorf("failed to resolve velopack feeds of version %s: %v", objID.Hex(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve the version's feeds"})
		return
	}
	sparkleTuples, err := info.SparkleVersionTuples(c.Request.Context(), db, objID)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		logrus.Errorf("failed to resolve sparkle feeds of version %s: %v", objID.Hex(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve the version's feeds"})
		return
	}
	links, result, err := repository.DeleteSpecificArtifactOfApp(objID, ctxQueryMap, c.Request.Context(), owner)
	if err != nil {
		logrus.Error(err)
	}
	if isArtifactDeleteRefused(err) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if isArtifactIndexOutOfRange(err) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete artifact"})
		return
	}
	if !result {
		c.JSON(http.StatusOK, gin.H{"deleteSpecificArtifactResult": false})
		return
	}
	checkAppVisibility, err := utils.CheckPrivate(ctxQueryMap["app_name"].(string), owner, db, c)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check private"})
		return
	}

	failedLinks := deleteLinksFromStorage(links, checkAppVisibility, env)

	cleanupCtx, cancelCleanup := utils.DetachedContext(c.Request.Context())
	defer cancelCleanup()

	if result {
		create.InvalidateAppCaches(cleanupCtx, db, rdb, performanceMode, owner, ctxQueryMap["app_name"].(string), []string{cacheChannel}, env)
	}

	if hasVelopackLink(links) {
		info.MaterializeVelopackForTuplesOrFull(cleanupCtx, db, env, owner, ctxQueryMap["app_name"].(string), velopackTuples, checkAppVisibility)
	}

	if hasSparkleLink(links) {
		info.MaterializeSparkleForTuplesOrFull(cleanupCtx, db, env, owner, ctxQueryMap["app_name"].(string), sparkleTuples, checkAppVisibility)
	}

	if result {
		create.EmitVersionEventByAppName(repository, owner, ctxQueryMap["app_name"].(string), objID, webhooks.EventVersionUpdated, username)
	}

	artifactResponse := gin.H{"deleteSpecificArtifactResult": result}
	if len(failedLinks) > 0 {
		logrus.Errorf("Failed to delete %d artifact(s) from storage for app %s", len(failedLinks), ctxQueryMap["app_name"].(string))
		artifactResponse["orphaned_links"] = failedLinks
	}
	c.JSON(http.StatusOK, artifactResponse)
}

func DeleteApp(c *gin.Context, repository db.AppRepository) {
	deleteEntity(c, repository, "app")
}

func DeleteChannel(c *gin.Context, repository db.AppRepository) {
	deleteEntity(c, repository, "channel")
}

func DeleteArch(c *gin.Context, repository db.AppRepository) {
	deleteEntity(c, repository, "arch")
}

func DeletePlatform(c *gin.Context, repository db.AppRepository) {
	deleteEntity(c, repository, "platform")
}

func deleteEntity(c *gin.Context, repository db.AppRepository, itemType string) {
	ctx, ctxErr := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer ctxErr()

	// Convert string to ObjectID
	objID, err := primitive.ObjectIDFromHex(c.Query("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	owner, err := utils.GetUsernameFromContext(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	var result interface{}
	switch itemType {
	case "channel":
		result, err = repository.DeleteChannel(objID, owner, ctx)
	case "platform":
		result, err = repository.DeletePlatform(objID, owner, ctx)
	case "arch":
		result, err = repository.DeleteArch(objID, owner, ctx)
	case "app":
		result, err = repository.DeleteApp(objID, owner, ctx)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid item type"})
		return
	}
	if err != nil {
		logrus.Error(err)
		details := apierr.ClientMessage(err, "internal server error")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete " + itemType, "details": details})
		return
	}
	var tag language.Tag
	titleCase := cases.Title(tag)

	capitalizedItemType := titleCase.String(itemType)
	c.JSON(http.StatusOK, gin.H{"delete" + capitalizedItemType + "Result.DeletedCount": result})
}

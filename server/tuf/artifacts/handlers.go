package artifacts

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"faynoSync/server/model"
	"faynoSync/server/tuf/tasks"
	"faynoSync/server/utils"
	"faynoSync/server/webhooks"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

type PublishArtifactsPayload struct {
	AppID   string `json:"app_id" binding:"required"`
	Version string `json:"version" binding:"required"`
}

// selectSignableArtifacts returns the artifacts a publish should add to TUF
// targets. Feeds are excluded
func selectSignableArtifacts(artifacts []model.Artifact) []model.Artifact {
	signable := make([]model.Artifact, 0, len(artifacts))
	for _, artifact := range artifacts {
		if artifact.IsFeed {
			logrus.Debugf("Skipping feed artifact (not a TUF target): %s", artifact.Link)
			continue
		}
		if !artifact.TufSigned {
			signable = append(signable, artifact)
		}
	}
	return signable
}

// ensureAppAccess applies the team user's allowed apps before anything is signed or removed;
// owner-scoped lookups alone cover every app of the admin.
func ensureAppAccess(c *gin.Context, appName string, mongoDatabase *mongo.Database) error {
	if _, err := utils.GetUsernameFromContext(c); err != nil {
		logrus.Errorf("Failed to get username from context: %v", err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return err
	}
	if err := utils.EnsureTeamUserAppAccess(c.Request.Context(), appName, mongoDatabase); err != nil {
		logrus.Error(err)
		utils.RespondTeamAccessError(c, err)
		return err
	}
	return nil
}

// ensureAppAccessByID runs the team user's app check before anything about a version is looked up,
// so 404 versus 403 does not tell a team user which versions exist outside their grant.
// metaFound is false when the owner has no such app: an admin then gets the usual answers, a team user is denied.
func ensureAppAccessByID(c *gin.Context, ctx context.Context, appID primitive.ObjectID, owner string, mongoDatabase *mongo.Database) (appName string, metaFound bool, err error) {
	var appMeta struct {
		AppName string `bson:"app_name"`
	}
	err = mongoDatabase.Collection("apps_meta").FindOne(ctx, bson.D{
		{Key: "_id", Value: appID},
		{Key: "owner", Value: owner},
	}).Decode(&appMeta)
	if err == nil {
		return appMeta.AppName, true, ensureAppAccess(c, appMeta.AppName, mongoDatabase)
	}
	if err != mongo.ErrNoDocuments {
		logrus.Errorf("Failed to find app meta: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to find app metadata",
		})
		return "", false, err
	}
	return "", false, denyTeamUser(c, mongoDatabase)
}

// denyTeamUser rejects a team user whose request names nothing that exists in the tenant,
// answering as for an app outside the grant.
func denyTeamUser(c *gin.Context, mongoDatabase *mongo.Database) error {
	teamUser, err := utils.CallerTeamUser(c.Request.Context(), mongoDatabase)
	if err != nil {
		logrus.Error(err)
		utils.RespondTeamAccessError(c, err)
		return err
	}
	if teamUser != nil {
		err = utils.ErrAccessDenied
		logrus.Errorf("Team user %s requested an app or version that does not exist in tenant %s", teamUser.ID.Hex(), teamUser.Owner)
		c.JSON(http.StatusForbidden, gin.H{"error": "you don't have access to this app"})
		return err
	}
	return nil
}

func PostPublishArtifacts(c *gin.Context, redisClient *redis.Client, mongoDatabase *mongo.Database) {
	owner, err := utils.GetOwnerFromContext(c)
	if err != nil {
		logrus.Errorf("Failed to get username from context: %v", err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}
	actor, _ := utils.GetUsernameFromContext(c)

	var payload PublishArtifactsPayload
	if err := c.ShouldBindJSON(&payload); err != nil {
		logrus.Errorf("Failed to parse publish artifacts payload: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("Invalid payload format: %v", err),
		})
		return
	}

	ctx := context.Background()

	appID, err := primitive.ObjectIDFromHex(payload.AppID)
	if err != nil {
		logrus.Errorf("Invalid app_id format: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("Invalid app_id format: %v", err),
		})
		return
	}

	appName, metaFound, err := ensureAppAccessByID(c, ctx, appID, owner, mongoDatabase)
	if err != nil {
		return
	}

	collection := mongoDatabase.Collection("apps")
	var appDoc model.SpecificApp
	filter := bson.D{
		{Key: "app_id", Value: appID},
		{Key: "version", Value: payload.Version},
		{Key: "owner", Value: owner},
	}

	err = collection.FindOne(ctx, filter).Decode(&appDoc)
	if err != nil {
		if err == mongo.ErrNoDocuments {
			logrus.Errorf("App version not found: app_id=%s, version=%s, owner=%s", payload.AppID, payload.Version, owner)
			c.JSON(http.StatusNotFound, gin.H{
				"error": fmt.Sprintf("App version not found: app_id=%s, version=%s", payload.AppID, payload.Version),
			})
			return
		}
		logrus.Errorf("Failed to find app document: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to find app document",
		})
		return
	}

	if !metaFound {
		logrus.Errorf("Failed to find app meta: %v", mongo.ErrNoDocuments)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to find app metadata",
		})
		return
	}

	unsignedArtifacts := selectSignableArtifacts(appDoc.Artifacts)

	if len(unsignedArtifacts) == 0 {
		logrus.Debugf("Nothing to sign for app_id=%s, version=%s", payload.AppID, payload.Version)
		c.JSON(http.StatusOK, gin.H{
			"message": "Nothing to sign: all signable artifacts are already signed",
			"data": gin.H{
				"app_id":    payload.AppID,
				"version":   payload.Version,
				"artifacts": []string{},
			},
		})
		return
	}

	logrus.Debugf("Found %d unsigned artifacts for app_id=%s, version=%s", len(unsignedArtifacts), payload.AppID, payload.Version)

	env := viper.GetViper()

	tufArtifacts := make([]Artifact, 0, len(unsignedArtifacts))

	successfullyConvertedArtifacts := make([]model.Artifact, 0, len(unsignedArtifacts))

	for _, mongoArtifact := range unsignedArtifacts {

		checkAppVisibility := strings.Contains(mongoArtifact.Link, "/download?key=")
		logrus.Debugf("Determined checkAppVisibility=%v for link: %s", checkAppVisibility, mongoArtifact.Link)

		tufArtifact, err := ConvertMongoArtifactToTUF(mongoArtifact, checkAppVisibility, env)
		if err != nil {
			logrus.Errorf("Failed to convert artifact to TUF format: %v", err)
			// Continue with other artifacts instead of failing completely
			continue
		}
		tufArtifacts = append(tufArtifacts, *tufArtifact)
		successfullyConvertedArtifacts = append(successfullyConvertedArtifacts, mongoArtifact)
	}

	if len(tufArtifacts) == 0 {
		logrus.Errorf("No valid artifacts to publish after conversion")
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "No valid artifacts to publish",
		})
		return
	}

	taskID := uuid.New().String()
	logrus.Debugf("Generated task_id for publish artifacts: %s", taskID)

	taskName := tasks.TaskNameAddArtifacts
	if err := tasks.SaveTaskStatus(redisClient, taskID, tasks.TaskStatePending, &tasks.TaskResult{
		Task: &taskName,
	}); err != nil {
		logrus.Warnf("Failed to save initial task status: %v", err)
	}

	if err := tasks.UpdateTaskState(redisClient, taskID, tasks.TaskStateStarted); err != nil {
		logrus.Warnf("Failed to update task state to STARTED: %v", err)
	}

	if err := tasks.UpdateTaskState(redisClient, taskID, tasks.TaskStateRunning); err != nil {
		logrus.Warnf("Failed to update task state to RUNNING: %v", err)
	}

	go func() {
		ctx := context.Background()
		if err := func() error {
			// Streaming large objects can take long, so this runs here and not in the request.
			verified, err := verifyUnverifiedArtifacts(ctx, env, successfullyConvertedArtifacts)
			if err != nil {
				return err
			}
			markArtifactsHashesVerified(ctx, mongoDatabase, appID, payload.Version, owner, verified)
			return AddArtifacts(
				ctx,
				redisClient,
				mongoDatabase,
				owner,
				appName,
				tufArtifacts,
				true,
				taskID,
			)
		}(); err != nil {
			logrus.Errorf("Failed to add artifacts to TUF: %v", err)
			errorMsg := err.Error()
			taskName := tasks.TaskNameAddArtifacts
			result := &tasks.TaskResult{
				Message: func() *string { s := "Publishing artifact(s) Failed"; return &s }(),
				Error:   &errorMsg,
				Status:  func() *bool { b := false; return &b }(),
				Task:    &taskName,
			}
			now := time.Now()
			result.LastUpdate = &now
			if err := tasks.SaveTaskStatus(redisClient, taskID, tasks.TaskStateFailure, result); err != nil {
				logrus.Errorf("Failed to save error task status: %v", err)
			}
			// Update only successfully converted artifacts with failure status
			updateAllArtifactsTUFStatus(ctx, mongoDatabase, appID, payload.Version, owner, successfullyConvertedArtifacts, false, &taskID)
			emitTufTaskFailed(appID, actor, taskID, tasks.TaskNameAddArtifacts, payload.Version, tufArtifacts, errorMsg)
		} else {
			// Update only successfully converted artifacts with success status
			updateAllArtifactsTUFStatus(ctx, mongoDatabase, appID, payload.Version, owner, successfullyConvertedArtifacts, true, &taskID)
		}
	}()

	artifactPaths := make([]string, len(tufArtifacts))
	for i, artifact := range tufArtifacts {
		artifactPaths[i] = artifact.Path
	}

	response := gin.H{
		"message": "Artifact(s) publishing started",
		"data": gin.H{
			"app_id":      payload.AppID,
			"version":     payload.Version,
			"artifacts":   artifactPaths,
			"task_id":     taskID,
			"last_update": time.Now(),
		},
	}

	c.JSON(http.StatusAccepted, response)
}

// updateAllArtifactsTUFStatus updates the TUF signing status for all artifacts in MongoDB for specific app version
func updateAllArtifactsTUFStatus(
	ctx context.Context,
	mongoDatabase *mongo.Database,
	appID primitive.ObjectID,
	version string,
	owner string,
	artifacts []model.Artifact,
	signed bool,
	taskID *string,
) {
	collection := mongoDatabase.Collection("apps")

	for _, artifact := range artifacts {

		filter := bson.D{
			{Key: "app_id", Value: appID},
			{Key: "version", Value: version},
			{Key: "owner", Value: owner},
			{Key: "artifacts", Value: bson.D{
				{Key: "$elemMatch", Value: bson.D{
					{Key: "link", Value: artifact.Link},
					{Key: "platform", Value: artifact.Platform},
					{Key: "arch", Value: artifact.Arch},
					{Key: "package", Value: artifact.Package},
				}},
			}},
		}

		update := bson.D{
			{Key: "$set", Value: bson.D{
				{Key: "artifacts.$.tuf_signed", Value: signed},
				{Key: "artifacts.$.tuf_task_id", Value: taskID},
				{Key: "updated_at", Value: time.Now()},
			}},
		}

		result, err := collection.UpdateOne(ctx, filter, update)
		if err != nil {
			logrus.Errorf("Failed to update artifact TUF status in MongoDB: %v", err)
			continue
		}

		if result.MatchedCount == 0 {
			logrus.Warnf("No artifact found to update TUF status: app_id=%s, version=%s, link=%s, platform=%s, arch=%s, package=%s",
				appID.Hex(), version, artifact.Link, artifact.Platform.Hex(), artifact.Arch.Hex(), artifact.Package)
		} else if result.ModifiedCount == 0 {
			logrus.Warnf("Artifact found but not modified (may already have same values): app_id=%s, version=%s, link=%s",
				appID.Hex(), version, artifact.Link)
		} else {
			logrus.Debugf("Successfully updated artifact TUF status: signed=%t, task_id=%v, link=%s", signed, taskID, artifact.Link)
		}
	}
}

func PostDeleteArtifacts(c *gin.Context, redisClient *redis.Client, mongoDatabase *mongo.Database) {
	owner, err := utils.GetOwnerFromContext(c)
	if err != nil {
		logrus.Errorf("Failed to get username from context: %v", err)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
		return
	}
	actor, _ := utils.GetUsernameFromContext(c)

	var payload DeleteArtifactsPayload
	if err := c.ShouldBindJSON(&payload); err != nil {
		logrus.Errorf("Failed to parse delete artifacts payload: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("Invalid payload format: %v", err),
		})
		return
	}

	ctx := context.Background()

	appID, err := primitive.ObjectIDFromHex(payload.AppID)
	if err != nil {
		logrus.Errorf("Invalid app_id format: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("Invalid app_id format: %v", err),
		})
		return
	}

	// The version is matched only after the access check, see ensureAppAccessByID.
	collection := mongoDatabase.Collection("apps")
	var appDoc model.SpecificApp
	filter := bson.D{
		{Key: "_id", Value: appID},
		{Key: "owner", Value: owner},
	}

	err = collection.FindOne(ctx, filter).Decode(&appDoc)
	if err != nil && err != mongo.ErrNoDocuments {
		logrus.Errorf("Failed to find app document: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to find app document",
		})
		return
	}
	docFound := err == nil

	var appName string
	metaFound := false
	if docFound {
		if appName, metaFound, err = ensureAppAccessByID(c, ctx, appDoc.AppID, owner, mongoDatabase); err != nil {
			return
		}
	} else if err := denyTeamUser(c, mongoDatabase); err != nil {
		return
	}

	if !docFound || appDoc.Version != payload.Version {
		logrus.Errorf("App version not found: app_id=%s, version=%s, owner=%s", payload.AppID, payload.Version, owner)
		c.JSON(http.StatusNotFound, gin.H{
			"error": fmt.Sprintf("App version not found: app_id=%s, version=%s", payload.AppID, payload.Version),
		})
		return
	}

	if !metaFound {
		logrus.Errorf("Failed to find app meta: %v", mongo.ErrNoDocuments)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to find app metadata",
		})
		return
	}

	// Convert artifact indices to actual artifacts
	artifactsToDelete := make([]model.Artifact, 0)
	for _, indexStr := range payload.ArtifactsToDelete {
		var index int
		if _, err := fmt.Sscanf(indexStr, "%d", &index); err != nil {
			logrus.Warnf("Invalid artifact index: %s, skipping", indexStr)
			continue
		}
		if index < 0 || index >= len(appDoc.Artifacts) {
			logrus.Warnf("Artifact index out of range: %d (total artifacts: %d), skipping", index, len(appDoc.Artifacts))
			continue
		}
		artifact := appDoc.Artifacts[index]
		if !artifact.TufSigned {
			logrus.Warnf("Artifact at index %d is not TUF signed, skipping", index)
			continue
		}
		artifactsToDelete = append(artifactsToDelete, artifact)
	}

	if len(artifactsToDelete) == 0 {
		logrus.Debugf("No valid artifacts to delete for app_id=%s, version=%s", payload.AppID, payload.Version)
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "No valid artifacts to delete (all must be TUF signed)",
		})
		return
	}

	logrus.Debugf("Found %d artifacts to delete for app_id=%s, version=%s", len(artifactsToDelete), payload.AppID, payload.Version)

	env := viper.GetViper()

	tufArtifacts := make([]Artifact, 0, len(artifactsToDelete))

	for _, mongoArtifact := range artifactsToDelete {
		checkAppVisibility := strings.Contains(mongoArtifact.Link, "/download?key=")
		logrus.Debugf("Determined checkAppVisibility=%v for link: %s", checkAppVisibility, mongoArtifact.Link)

		tufArtifact, err := ConvertMongoArtifactToTUF(mongoArtifact, checkAppVisibility, env)
		if err != nil {
			logrus.Errorf("Failed to convert artifact to TUF format: %v", err)
			continue
		}
		tufArtifacts = append(tufArtifacts, *tufArtifact)
	}

	if len(tufArtifacts) == 0 {
		logrus.Errorf("No valid artifacts to delete after conversion")
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "No valid artifacts to delete",
		})
		return
	}

	taskID := uuid.New().String()
	logrus.Debugf("Generated task_id for delete artifacts: %s", taskID)

	taskName := tasks.TaskNameRemoveArtifacts
	if err := tasks.SaveTaskStatus(redisClient, taskID, tasks.TaskStatePending, &tasks.TaskResult{
		Task: &taskName,
	}); err != nil {
		logrus.Warnf("Failed to save initial task status: %v", err)
	}

	if err := tasks.UpdateTaskState(redisClient, taskID, tasks.TaskStateStarted); err != nil {
		logrus.Warnf("Failed to update task state to STARTED: %v", err)
	}

	if err := tasks.UpdateTaskState(redisClient, taskID, tasks.TaskStateRunning); err != nil {
		logrus.Warnf("Failed to update task state to RUNNING: %v", err)
	}

	go func() {
		ctx := context.Background()
		if err := RemoveArtifacts(
			ctx,
			redisClient,
			mongoDatabase,
			owner,
			appName,
			tufArtifacts,
			taskID,
		); err != nil {
			logrus.Errorf("Failed to remove artifacts from TUF: %v", err)
			errorMsg := err.Error()
			taskName := tasks.TaskNameRemoveArtifacts
			result := &tasks.TaskResult{
				Message: func() *string { s := "Deleting artifact(s) from TUF metadata Failed"; return &s }(),
				Error:   &errorMsg,
				Status:  func() *bool { b := false; return &b }(),
				Task:    &taskName,
			}
			now := time.Now()
			result.LastUpdate = &now
			if err := tasks.SaveTaskStatus(redisClient, taskID, tasks.TaskStateFailure, result); err != nil {
				logrus.Errorf("Failed to save error task status: %v", err)
			}
			emitTufTaskFailed(appDoc.AppID, actor, taskID, tasks.TaskNameRemoveArtifacts, payload.Version, tufArtifacts, errorMsg)
			return
		}
		updateArtifactsTUFStatusToDeleted(ctx, mongoDatabase, appDoc.AppID, payload.Version, owner, artifactsToDelete, &taskID)
	}()

	artifactPaths := make([]string, len(tufArtifacts))
	for i, artifact := range tufArtifacts {
		artifactPaths[i] = artifact.Path
	}

	response := gin.H{
		"message": "Artifact(s) deletion started",
		"data": gin.H{
			"app_id":      payload.AppID,
			"version":     payload.Version,
			"artifacts":   artifactPaths,
			"task_id":     taskID,
			"last_update": time.Now(),
		},
	}

	c.JSON(http.StatusAccepted, response)
}

func updateArtifactsTUFStatusToDeleted(
	ctx context.Context,
	mongoDatabase *mongo.Database,
	appID primitive.ObjectID,
	version string,
	owner string,
	artifacts []model.Artifact,
	taskID *string,
) {
	collection := mongoDatabase.Collection("apps")

	for _, artifact := range artifacts {
		filter := bson.D{
			{Key: "app_id", Value: appID},
			{Key: "version", Value: version},
			{Key: "owner", Value: owner},
			{Key: "artifacts", Value: bson.D{
				{Key: "$elemMatch", Value: bson.D{
					{Key: "link", Value: artifact.Link},
					{Key: "platform", Value: artifact.Platform},
					{Key: "arch", Value: artifact.Arch},
					{Key: "package", Value: artifact.Package},
				}},
			}},
		}

		update := bson.D{
			{Key: "$set", Value: bson.D{
				{Key: "artifacts.$.tuf_signed", Value: false},
				{Key: "artifacts.$.tuf_task_id", Value: taskID},
				{Key: "updated_at", Value: time.Now()},
			}},
		}

		result, err := collection.UpdateOne(ctx, filter, update)
		if err != nil {
			logrus.Errorf("Failed to update artifact TUF status in MongoDB: %v", err)
			continue
		}

		if result.MatchedCount == 0 {
			logrus.Warnf("No artifact found to update TUF status: app_id=%s, version=%s, link=%s, platform=%s, arch=%s, package=%s",
				appID.Hex(), version, artifact.Link, artifact.Platform.Hex(), artifact.Arch.Hex(), artifact.Package)
		} else if result.ModifiedCount == 0 {
			logrus.Warnf("Artifact found but not modified (may already have same values): app_id=%s, version=%s, link=%s",
				appID.Hex(), version, artifact.Link)
		} else {
			logrus.Debugf("Successfully updated artifact TUF status to deleted: signed=false, task_id=%v, link=%s", taskID, artifact.Link)
		}
	}
}

func emitTufTaskFailed(appID primitive.ObjectID, actor, taskID string, task tasks.TaskName, version string, artifacts []Artifact, errorMsg string) {
	paths := make([]string, len(artifacts))
	for i, artifact := range artifacts {
		paths[i] = artifact.Path
	}
	data := webhooks.TufPublishFailedData{
		TaskID:    taskID,
		Task:      string(task),
		Version:   version,
		Artifacts: paths,
		Error:     webhooks.TruncateError(errorMsg),
	}
	webhooks.Emit(appID, webhooks.EventTufPublishFailed, actor, func(context.Context) (any, error) {
		return data, nil
	})
}

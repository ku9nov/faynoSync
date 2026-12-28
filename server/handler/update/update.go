package update

import (
	"context"
	"encoding/json"
	"errors"
	db "faynoSync/mongod"
	"faynoSync/server/handler/apierr"
	"faynoSync/server/handler/create"
	"faynoSync/server/handler/info"
	"faynoSync/server/model"
	"faynoSync/server/utils"
	"faynoSync/server/utils/updaters"
	"faynoSync/server/utils/updaters/sparkle"
	"faynoSync/server/utils/updaters/velopack"
	"faynoSync/server/webhooks"
	"mime/multipart"
	"net/http"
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

func UpdateItem(c *gin.Context, repository db.AppRepository, itemType string) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()

	// Get username from JWT token
	owner, err := utils.GetUsernameFromContext(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	var result interface{}
	var resultError error
	var previousReports bool
	var requestedReports bool
	var shouldSyncReportKey bool
	var appObjectID primitive.ObjectID
	var hasCurrentAppState bool
	switch itemType {
	case "channel":
		var req model.UpdateChannelRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
			return
		}
		if err := utils.ValidateItemName(itemType, req.ChannelName); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		objectID, err := primitive.ObjectIDFromHex(req.ID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id format"})
			return
		}
		result, resultError = repository.UpdateChannel(objectID, req.ChannelName, owner, ctx)
	case "platform":
		var req model.UpdatePlatformRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
			return
		}
		if err := utils.ValidateItemName(itemType, req.PlatformName); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		// Validate updaters
		if err := updaters.ValidateUpdaters(req.Updaters); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		objectID, err := primitive.ObjectIDFromHex(req.ID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id format"})
			return
		}
		result, resultError = repository.UpdatePlatform(objectID, req.PlatformName, req.Updaters, owner, ctx)
	case "arch":
		var req model.UpdateArchRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
			return
		}
		if err := utils.ValidateItemName(itemType, req.ArchID); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		objectID, err := primitive.ObjectIDFromHex(req.ID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id format"})
			return
		}
		result, resultError = repository.UpdateArch(objectID, req.ArchID, owner, ctx)
	case "app":
		jsonData := c.PostForm("data")
		if jsonData == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "No JSON data provided"})
			return
		}

		var params map[string]string
		if err := json.Unmarshal([]byte(jsonData), &params); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON data"})
			return
		}

		id, idExists := params["id"]
		if !idExists || id == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "id is required"})
			return
		}

		paramName := itemType
		paramValue, exists := params[paramName]
		if !exists || paramValue == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": paramName + " is required"})
			return
		}
		objectID, err := primitive.ObjectIDFromHex(id)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id format"})
			return
		}
		appObjectID = objectID
		currentApp, appErr := repository.GetAppByID(objectID, owner, ctx)
		if appErr != nil {
			if errors.Is(appErr, utils.ErrAppNotFound) {
				c.JSON(http.StatusNotFound, gin.H{"error": appErr.Error()})
				return
			}
			logrus.WithError(appErr).Error("failed to fetch app for update")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
			return
		}

		if cdnParam, cdnParamExists := params["cdn"]; cdnParamExists {
			if err := utils.ValidatePrivateCdnEdge(currentApp.Private, utils.GetBoolParam(cdnParam)); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}
		downloadMode, downloadModeExists := params["download_mode"]
		if downloadModeExists {
			if !currentApp.Private {
				c.JSON(http.StatusBadRequest, gin.H{"error": "download_mode is only supported for private apps"})
				return
			}
			if err := utils.ValidateDownloadMode(downloadMode); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}

		var logoLink string
		form, _ := c.MultipartForm()
		hasLogo := form != nil && len(form.File["file"]) > 0
		// A legacy name stored before validation stays editable as long as no key is built from it.
		if paramValue != currentApp.AppName || hasLogo {
			if err := utils.ValidateItemName(itemType, paramValue); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}
		if form != nil {
			files := form.File["file"]
			if len(files) > 0 {
				file := files[0]
				logoLink, err = utils.UploadLogo(paramValue, owner, file, c, viper.GetViper())
				if err != nil {
					logrus.Error(err)
					c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to upload logo to S3"})
					return
				}
			}
		}
		description := params["description"]
		tuf := utils.GetBoolParam(params["tuf"])

		hasCurrentAppState = true
		previousReports = currentApp.Reports
		reports := currentApp.Reports
		cdnEdge := currentApp.CdnEdge

		if reportParam, reportParamExists := params["reports"]; reportParamExists {
			reports = utils.GetBoolParam(reportParam)
			shouldSyncReportKey = true
		}
		if cdnParam, cdnParamExists := params["cdn"]; cdnParamExists {
			cdnEdge = utils.GetBoolParam(cdnParam)
		}
		requestedReports = reports
		result, resultError = repository.UpdateApp(objectID, paramValue, logoLink, tuf, description, reports, cdnEdge, downloadMode, owner, ctx)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid item type"})
		return
	}
	if resultError != nil {
		logrus.Errorf("Failed to update %s: %v", itemType, resultError)
		message := apierr.ClientMessage(resultError, "failed to update "+itemType)
		c.JSON(http.StatusInternalServerError, gin.H{"error": message})
		return
	}

	if itemType == "app" && shouldSyncReportKey && hasCurrentAppState && previousReports != requestedReports {
		if requestedReports {
			if _, createReportKeyErr := repository.CreateReportKey(appObjectID, owner, ctx); createReportKeyErr != nil {
				logrus.Errorf("Failed to create report key of app %s: %v", appObjectID.Hex(), createReportKeyErr)
				message := apierr.ClientMessage(createReportKeyErr, "failed to create report key")
				c.JSON(http.StatusInternalServerError, gin.H{"error": message})
				return
			}
		} else {
			if _, deleteReportKeyErr := repository.DeleteReportKey(appObjectID, owner, ctx); deleteReportKeyErr != nil {
				logrus.Errorf("Failed to delete report key of app %s: %v", appObjectID.Hex(), deleteReportKeyErr)
				message := apierr.ClientMessage(deleteReportKeyErr, "failed to delete report key")
				c.JSON(http.StatusInternalServerError, gin.H{"error": message})
				return
			}
		}
	}
	var tag language.Tag
	titleCase := cases.Title(tag)

	capitalizedItemType := titleCase.String(itemType)
	c.JSON(http.StatusOK, gin.H{"update" + capitalizedItemType + "Result.Updated": result})
}

func UpdateChannel(c *gin.Context, repository db.AppRepository) {
	UpdateItem(c, repository, "channel")
}

func UpdatePlatform(c *gin.Context, repository db.AppRepository) {
	UpdateItem(c, repository, "platform")
}

func UpdateArch(c *gin.Context, repository db.AppRepository) {
	UpdateItem(c, repository, "arch")
}

func UpdateApp(c *gin.Context, repository db.AppRepository) {
	UpdateItem(c, repository, "app")
}

func UpdateSpecificApp(c *gin.Context, repository db.AppRepository, db *mongo.Database, rdb *redis.Client, performanceMode bool) {
	// Get username from JWT token
	owner, err := utils.GetUsernameFromContext(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	// Resolve the actual owner (admin) for S3 paths; team users must store under their admin
	s3Owner, err := utils.ResolveRequestOwner(c.Request.Context(), owner, db)
	if err != nil {
		logrus.Error(err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve owner"})
		return
	}

	ctxQueryMap, err := utils.ValidateUpdateParams(c, db, s3Owner)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Add intermediate field to ctxQueryMap if it exists in the request
	if intermediate := c.PostForm("intermediate"); intermediate != "" {
		ctxQueryMap["intermediate"] = intermediate
	}

	// Convert string to ObjectID
	objID, err := primitive.ObjectIDFromHex(ctxQueryMap["id"].(string))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	delete(ctxQueryMap, "id")

	form, _ := c.MultipartForm()

	checkAppVisibility, err := utils.CheckPrivate(ctxQueryMap["app_name"].(string), s3Owner, db, c)
	if err != nil {
		logrus.Error(err)
		if errors.Is(err, utils.ErrAppNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check private"})
		return
	}
	var links []string
	var extensions []string
	var fileHashes []map[string]string
	var fileLengths []int64
	var result bool
	var isVelopack bool
	var isSparkle bool
	var files []*multipart.FileHeader
	var fileNames []string
	var updaterType string
	var publishEvent string
	var appID primitive.ObjectID
	appName, _ := ctxQueryMap["app_name"].(string)
	finalize := func(failed bool) {
		ctx, cancel := utils.DetachedContext(c.Request.Context())
		defer cancel()
		create.InvalidatePublishCaches(
			ctx,
			ctxQueryMap,
			db,
			rdb,
			performanceMode,
			s3Owner,
			appName,
			viper.GetViper(),
			"Updating app",
		)

		var requestTuples []info.FeedTuple
		if failed {
			// An uploaded feed has already replaced the managed one, and the version may list none of the files.
			isVelopack = isVelopack || updaterType == velopack.UpdaterType
			isSparkle = isSparkle || updaterType == sparkle.UpdaterType
			requestTuples = info.TupleFromContext(ctxQueryMap)
		} else {
			create.CopyVelopackInstallersToDefault(ctx, ctxQueryMap, s3Owner, fileNames, checkAppVisibility, viper.GetViper())
		}

		// A version-level change (publish/critical/changelog) or an added artifact can
		// affect every feed the version has artifacts in — regenerate exactly those
		// tuples, not the whole app. On any error deriving them, fall back to full.
		if isVelopack {
			var tuples []info.FeedTuple
			if t, err := info.VelopackVersionTuples(ctx, db, objID); err == nil {
				tuples = append(t, requestTuples...)
			}
			info.MaterializeVelopackForTuplesOrFull(ctx, db, viper.GetViper(), s3Owner, appName, tuples, checkAppVisibility)
		}

		if isSparkle {
			var tuples []info.FeedTuple
			if t, err := info.SparkleVersionTuples(ctx, db, objID); err == nil {
				tuples = append(t, requestTuples...)
			}
			info.MaterializeSparkleForTuplesOrFull(ctx, db, viper.GetViper(), s3Owner, appName, tuples, checkAppVisibility)
		}
	}
	if form != nil {
		files = form.File["file"] // Assuming the field name is "file" not "files"
		fileNames = create.FileNames(files)
		if channel, _ := ctxQueryMap["channel"].(string); channel == "" && len(files) > 0 {
			versionChannel, err := utils.VersionChannelName(c.Request.Context(), db, objID, s3Owner)
			if err != nil {
				logrus.Errorf("failed to resolve channel of version %s: %v", objID.Hex(), err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to resolve version channel"})
				return
			}
			logrus.Debugf("Channel omitted on update of version %s, using its own: %q", objID.Hex(), versionChannel)
			ctxQueryMap["channel"] = versionChannel
		}
		// Checked before any object is written; repository.UpdateSpecificApp repeats it only after the upload.
		if err := utils.EnsureTeamUserUploadAccess(c.Request.Context(), ctxQueryMap, db); err != nil {
			logrus.Error(err)
			utils.RespondTeamAccessError(c, err)
			return
		}
		updaterType, _ = ctxQueryMap["updater"].(string)
		// Validate updater requirements
		if updater, exists := ctxQueryMap["updater"]; exists && updater != "" {
			updaterStr := updater.(string)
			if err := updaters.ValidatePrivate(updaterStr, checkAppVisibility); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			channel, _ := ctxQueryMap["channel"].(string)
			if err := updaters.ValidatePrivateFeedChannel(updaterStr, channel, fileNames, checkAppVisibility); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			if err := updaters.ValidateFiles(fileNames, updaterStr); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			// Ingest updater metadata from the uploaded feed so artifacts added to
			// an existing version (e.g. a new platform/arch via the edit modal)
			// carry it and get materialized, mirroring the create flow.
			if updaterStr == velopack.UpdaterType {
				velopackMeta, err := create.ParseVelopackFeed(files)
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				ctxQueryMap["velopack_meta"] = velopackMeta
			}
			if updaterStr == sparkle.UpdaterType {
				sparkleMeta, err := create.ParseSparkleAppcast(files)
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				if err := sparkle.ValidateArchivesInAppcast(fileNames, sparkleMeta); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				ctxQueryMap["sparkle_meta"] = sparkleMeta
			}
		}
		// Checked before any object is written: a file already stored for this version is
		// rejected instead of overwritten in storage while its recorded hashes stay stale.
		_, requestConflict, storedConflict, err := create.PlanUploadPlacements(c.Request.Context(), db, s3Owner, ctxQueryMap, fileNames, viper.GetViper(), checkAppVisibility, true)
		if err != nil {
			logrus.Errorf("failed to check artifact conflicts: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check existing artifacts"})
			return
		}
		if requestConflict != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": requestConflict})
			return
		}
		if storedConflict != "" {
			c.JSON(http.StatusConflict, gin.H{"error": storedConflict})
			return
		}
		for _, file := range files {
			// Calculate hashes and length before uploading to S3
			hashes, length, err := utils.CalculateFileHashes(file)
			if err != nil {
				logrus.Error(err)
				if len(links) > 0 {
					finalize(true)
				}
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to calculate file hashes"})
				return
			}
			fileHashes = append(fileHashes, hashes)
			fileLengths = append(fileLengths, length)
			link, ext, err := utils.UploadToS3(ctxQueryMap, s3Owner, file, c, viper.GetViper(), checkAppVisibility)
			if err != nil {
				logrus.Error(err)
				if len(links) > 0 {
					finalize(true)
				}
				c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to upload file to S3"})
				return
			}
			links = append(links, link)
			extensions = append(extensions, ext)
		}
	}

	if len(links) > 0 {
		for i, link := range links {
			// Add hashes and length to ctxQueryMap for this specific file
			fileCtxQuery := make(map[string]interface{})
			for k, v := range ctxQueryMap {
				fileCtxQuery[k] = v
			}
			fileCtxQuery["hashes"] = fileHashes[i]
			fileCtxQuery["length"] = fileLengths[i]
			fileCtxQuery["hashes_verified"] = true
			fileCtxQuery["is_feed"] = updaters.IsFeedFile(files[i].Filename, updaterType)
			if _, ok := ctxQueryMap["velopack_meta"]; ok {
				fileCtxQuery["file_name"] = files[i].Filename
			}
			if _, ok := ctxQueryMap["sparkle_meta"]; ok {
				fileCtxQuery["file_name"] = files[i].Filename
			}
			versionUpdate, err := repository.UpdateSpecificApp(objID, owner, fileCtxQuery, link, extensions[i], c.Request.Context())
			if err != nil {
				logrus.Errorf("Error updating link %d: %v", i, err)
				finalize(true)
				// The files before this one stay stored, and a publish the first one made is live.
				if i > 0 {
					create.EmitVersionEvent(repository, appID, objID, webhooks.EventVersionUploaded, owner)
				}
				if publishEvent != "" {
					create.EmitVersionEvent(repository, appID, objID, publishEvent, owner)
				}
				message := apierr.ClientMessage(err, "failed to update app version")
				c.JSON(http.StatusInternalServerError, gin.H{"error": message})
				return
			}
			result = versionUpdate.Updated
			isVelopack = isVelopack || versionUpdate.Velopack
			isSparkle = isSparkle || versionUpdate.Sparkle
			publishEvent = publishTransitionEvent(versionUpdate, publishEvent)
			appID = versionUpdate.AppID
		}
	} else {
		// Handle the case when there are no files to upload
		versionUpdate, err := repository.UpdateSpecificApp(objID, owner, ctxQueryMap, "", "", c.Request.Context())
		if err != nil {
			logrus.Error(err)
			message := apierr.ClientMessage(err, "failed to update app version")
			c.JSON(http.StatusInternalServerError, gin.H{"error": message})
			return
		}
		result = versionUpdate.Updated
		isVelopack = versionUpdate.Velopack
		isSparkle = versionUpdate.Sparkle
		publishEvent = publishTransitionEvent(versionUpdate, publishEvent)
		appID = versionUpdate.AppID
	}
	finalize(false)

	// A publish transition reaches every card of the version by itself; a change without one
	// (changelog, critical, rollout) only edits the cards that exist.
	switch {
	case len(links) > 0:
		create.EmitVersionEvent(repository, appID, objID, webhooks.EventVersionUploaded, owner)
	case publishEvent == "" && result:
		create.EmitVersionEvent(repository, appID, objID, webhooks.EventVersionUpdated, owner)
	}
	if publishEvent != "" {
		create.EmitVersionEvent(repository, appID, objID, publishEvent, owner)
	}

	c.JSON(http.StatusOK, gin.H{"updatedResult.Updated": result})
}

// publishTransitionEvent keeps the first transition seen: with several files only the
// first update can change "published", the later ones see it already changed.
func publishTransitionEvent(update db.VersionUpdate, current string) string {
	if current != "" || update.PublishedBefore == update.PublishedAfter {
		return current
	}
	if update.PublishedAfter {
		return webhooks.EventVersionPublished
	}
	return webhooks.EventVersionUnpublished
}

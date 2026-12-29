package utils

import (
	"errors"
	"net/http/httputil"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// ErrAppNotFound reports that the requested app does not belong to the caller.
var ErrAppNotFound = errors.New("app_name not found in apps_meta collection")

// ErrParamCheckFailed replaces a database error met while checking request parameters, so it never reaches the client.
var ErrParamCheckFailed = errors.New("failed to check parameters")

func paramCheckFailed(err error) error {
	logrus.Errorf("Failed to check request parameters: %v", err)
	return ErrParamCheckFailed
}

// UpdaterNotSupported is the updater CheckPlatformsLatest resolves when the platform does not offer the requested one.
const UpdaterNotSupported = "updater not supported"

func DumpRequest(c *gin.Context) {
	requestDump, err := httputil.DumpRequest(c.Request, true)
	if err != nil {
		logrus.Errorln("Error dumping request:", err)
	}
	logrus.Debugln("Request data:", string(requestDump))
}

// The "required" checks deliberately count across all owners (a self-hosted instance
// that started using channels/platforms/archs must keep using them); lookups by name
// are scoped to the owner, since names are unique only per owner.
func CheckPlatforms(input, owner string, db *mongo.Database, ctx *gin.Context) error {
	if input == "" {
		filter := bson.M{"platform_name": bson.M{"$exists": true}}
		count, err := db.Collection("apps_meta").CountDocuments(ctx, filter)
		if err != nil {
			return paramCheckFailed(err)
		}

		if count > 0 {
			return errors.New("you have a created platforms, setting platform is required")
		}

		return nil
	}
	// Check if the platform exists in the database
	cursor, err := db.Collection("apps_meta").Find(ctx, bson.M{"platform_name": input, "owner": owner})
	if err != nil {
		return paramCheckFailed(err)
	}
	defer cursor.Close(ctx)

	// Check if any documents were returned
	if !cursor.Next(ctx) {
		return errors.New("wrong name of platform. Platform does not exist")
	}

	// If a document was returned, the channel exists
	return nil
}

func CheckArchsLatest(input, owner string, db *mongo.Database, ctx *gin.Context) (string, error) {
	if input == "" {
		filter := bson.M{"arch_id": bson.M{"$exists": true}}
		count, err := db.Collection("apps_meta").CountDocuments(ctx, filter)
		if err != nil {
			return "", paramCheckFailed(err)
		}

		if count > 0 {
			return "", nil
		}

		return "", nil
	} else {
		// Check if the channel exists in the database
		cursor, err := db.Collection("apps_meta").Find(ctx, bson.M{"arch_id": input, "owner": owner})
		if err != nil {
			return "", paramCheckFailed(err)
		}
		defer cursor.Close(ctx)

		// Check if any documents were returned
		if !cursor.Next(ctx) {
			input = ""
		}
	}
	return input, nil
}

func CheckArchs(input, owner string, db *mongo.Database, ctx *gin.Context) error {
	if input == "" {
		filter := bson.M{"arch_id": bson.M{"$exists": true}}
		count, err := db.Collection("apps_meta").CountDocuments(ctx, filter)
		if err != nil {
			return paramCheckFailed(err)
		}

		if count > 0 {
			return errors.New("you have a created archs, setting arch is required")
		}

		return nil
	}
	// Check if the channel exists in the database
	cursor, err := db.Collection("apps_meta").Find(ctx, bson.M{"arch_id": input, "owner": owner})
	if err != nil {
		return paramCheckFailed(err)
	}
	defer cursor.Close(ctx)

	// Check if any documents were returned
	if !cursor.Next(ctx) {
		return errors.New("wrong name of arch. Arch does not exist")
	}

	// If a document was returned, the channel exists
	return nil
}

func CheckChannels(input, owner string, db *mongo.Database, ctx *gin.Context) error {
	if input == "" {
		filter := bson.M{"channel_name": bson.M{"$exists": true}}
		count, err := db.Collection("apps_meta").CountDocuments(ctx, filter)
		if err != nil {
			return paramCheckFailed(err)
		}

		if count > 0 {
			return errors.New("you have a created channels, setting channel is required")
		}

		return nil
	}
	// Check if the channel exists in the database
	cursor, err := db.Collection("apps_meta").Find(ctx, bson.M{"channel_name": input, "owner": owner})
	if err != nil {
		return paramCheckFailed(err)
	}
	defer cursor.Close(ctx)

	// Check if any documents were returned
	if !cursor.Next(ctx) {
		return errors.New("wrong name of channel. Channel does not exist")
	}

	// If a document was returned, the channel exists
	return nil
}

func CheckPlatformsLatest(input, updater, owner string, db *mongo.Database, ctx *gin.Context) (string, string, error) {
	logrus.Debugf("CheckPlatformsLatest called with input: '%s', updater: '%s'", input, updater)

	if input == "" {
		logrus.Debug("Input is empty, checking for any platforms with platform_name field")
		filter := bson.M{"platform_name": bson.M{"$exists": true}}
		count, err := db.Collection("apps_meta").CountDocuments(ctx, filter)
		if err != nil {
			logrus.Debugf("Error counting documents: %v", err)
			return "", "", paramCheckFailed(err)
		}

		logrus.Debugf("Found %d documents with platform_name field", count)
		if count > 0 {
			logrus.Debug("Returning empty strings as platforms exist")
			return "", "", nil
		}

		logrus.Debug("No platforms found, returning empty strings")
		return "", "", nil
	} else {
		logrus.Debugf("Checking if platform '%s' exists in database", input)
		// Check if the platform exists in the database
		cursor, err := db.Collection("apps_meta").Find(ctx, bson.M{"platform_name": input, "owner": owner})
		if err != nil {
			logrus.Debugf("Error finding platform '%s': %v", input, err)
			return "", "", paramCheckFailed(err)
		}
		defer cursor.Close(ctx)

		// Check if any documents were returned
		if !cursor.Next(ctx) {
			logrus.Debugf("Platform '%s' not found, setting input to empty", input)
			input = ""
		} else {
			logrus.Debugf("Platform '%s' found, proceeding with updater logic", input)
			cursor.Close(ctx)
			cursor, err = db.Collection("apps_meta").Find(ctx, bson.M{"platform_name": input, "owner": owner})
			if err != nil {
				logrus.Debugf("Error finding platform '%s' for updater check: %v", input, err)
				return "", "", paramCheckFailed(err)
			}
			defer cursor.Close(ctx)

			// Handle updater logic
			if updater == "" {
				logrus.Debug("Updater is empty, looking for default updater")
				// If updater is empty, return default updater
				for cursor.Next(ctx) {
					var document bson.M
					if err := cursor.Decode(&document); err != nil {
						logrus.Debugf("Error decoding document: %v", err)
						continue
					}
					if updaters, ok := document["updaters"].(bson.A); ok {
						logrus.Debugf("Found %d updaters in document", len(updaters))
						for _, u := range updaters {
							if updaterObj, ok := u.(bson.M); ok {
								if isDefault, ok := updaterObj["default"].(bool); ok && isDefault {
									if updaterType, ok := updaterObj["type"].(string); ok {
										logrus.Debugf("Found default updater: %s", updaterType)
										return input, updaterType, nil
									}
								}
							}
						}
					} else {
						logrus.Debug("No updaters field found in document")
					}
				}
				logrus.Debug("No default updater found, returning empty updater")
				return input, "", nil
			} else {
				logrus.Debugf("Looking for specific updater: '%s'", updater)
				// If updater is specified, check if it exists
				foundUpdater := ""
				for cursor.Next(ctx) {
					var document bson.M
					if err := cursor.Decode(&document); err != nil {
						logrus.Debugf("Error decoding document: %v", err)
						continue
					}
					if updaters, ok := document["updaters"].(bson.A); ok {
						logrus.Debugf("Found %d updaters in document", len(updaters))
						for _, u := range updaters {
							if updaterObj, ok := u.(bson.M); ok {
								if updaterType, ok := updaterObj["type"].(string); ok {
									logrus.Debugf("Checking updater type: '%s' against requested: '%s'", updaterType, updater)

									if updaterType == updater {
										logrus.Debugf("Exact match found for updater: %s", updaterType)
										foundUpdater = updaterType
										break
									}
									// Check for prefix match (e.g., "squirrel" matches "squirrel_darwin")
									if strings.HasPrefix(updaterType, updater+"_") {
										logrus.Debugf("Prefix match found for updater: %s (matches %s)", updaterType, updater)
										foundUpdater = updaterType
										break
									}
								}
							}
						}
					} else {
						logrus.Debug("No updaters field found in document")
					}
				}

				if foundUpdater != "" {
					logrus.Debugf("Returning found updater: %s", foundUpdater)
					return input, foundUpdater, nil
				} else {
					logrus.Debugf("Updater '%s' not supported for platform '%s'", updater, input)
					return input, UpdaterNotSupported, nil
				}
			}
		}
	}
	logrus.Debug("Returning default values (input: '', updater: '')")
	return input, "", nil
}

// CheckPrivate resolves the visibility of the caller's own app.
func CheckPrivate(appName, owner string, db *mongo.Database, ctx *gin.Context) (bool, error) {
	var appMeta struct {
		Private bool `bson:"private"`
	}
	err := db.Collection("apps_meta").FindOne(ctx, bson.M{"app_name": appName, "owner": owner}).Decode(&appMeta)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return false, ErrAppNotFound
		}
		return false, err
	}
	return appMeta.Private, nil
}

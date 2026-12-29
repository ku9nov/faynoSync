package mongod

import (
	"context"
	"errors"
	"faynoSync/server/model"
	"fmt"
	"strconv"
	"time"

	"github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func (c *appRepository) FetchVersionsByIDs(ids []primitive.ObjectID, owner string, ctx context.Context) ([]*model.SpecificAppWithoutIDs, error) {
	if len(ids) == 0 {
		return nil, nil
	}

	collection := c.client.Database(c.config.Database).Collection("apps")

	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"_id": bson.M{"$in": ids}, "owner": owner}}},
	}
	pipeline = append(pipeline, c.getBasePipeline()...)

	logrus.Debug("MongoDB Pipeline for FetchVersionsByIDs: ", pipeline)

	cur, err := collection.Aggregate(ctx, pipeline)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	return c.processApps(cur, ctx)
}

func (c *appRepository) FetchVersionOwners(ids []primitive.ObjectID, ctx context.Context) (map[primitive.ObjectID]string, error) {
	owners := make(map[primitive.ObjectID]string, len(ids))
	if len(ids) == 0 {
		return owners, nil
	}

	collection := c.client.Database(c.config.Database).Collection("apps")

	cur, err := collection.Find(
		ctx,
		bson.M{"_id": bson.M{"$in": ids}},
		options.Find().SetProjection(bson.M{"owner": 1}),
	)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	for cur.Next(ctx) {
		var doc struct {
			ID    primitive.ObjectID `bson:"_id"`
			Owner string             `bson:"owner"`
		}
		if err := cur.Decode(&doc); err != nil {
			return nil, err
		}
		owners[doc.ID] = doc.Owner
	}

	return owners, cur.Err()
}

func (c *appRepository) DeleteVersionsByIDs(ids []primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}

	collection := c.client.Database(c.config.Database).Collection("apps")

	deleteResult, err := collection.DeleteMany(ctx, bson.M{"_id": bson.M{"$in": ids}, "owner": owner})
	if err != nil {
		logrus.Error(err)

		return 0, err
	}

	return deleteResult.DeletedCount, nil
}

// ErrPrivateFeedArtifactDelete keeps a private app's feed downloadable: /download resolves a
// key only through an artifact record, and the rematerialized feed would be left without one.
var ErrPrivateFeedArtifactDelete = errors.New("the update feed of a private app cannot be deleted on its own; delete the version instead")

var ErrArtifactIndexOutOfRange = errors.New("artifact index is outside the version's artifact list")

// ErrSignedArtifactDelete keeps the record the TUF unsign needs to find the target in targets metadata.
var ErrSignedArtifactDelete = errors.New("the artifact is signed with TUF; unsign it before deleting it")

func (c *appRepository) DeleteSpecificArtifactOfApp(id primitive.ObjectID, ctxQuery map[string]interface{}, ctx context.Context, owner string) ([]string, bool, error) {
	var appMeta appMetaDoc
	var err error
	var links []string
	collection := c.client.Database(c.config.Database).Collection("apps")
	metaCollection := c.client.Database(c.config.Database).Collection("apps_meta")

	// getMeta turns every error into "not found"; a failed lookup must not read as an unknown app.
	err = metaCollection.FindOne(ctx, bson.D{{Key: "app_name", Value: ctxQuery["app_name"].(string)}, {Key: "owner", Value: owner}}).Decode(&appMeta)
	if err != nil {
		logrus.Errorln("Error getting app_id in DeleteSpecificArtifactOfApp:", err)
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, false, nil
		}
		return nil, false, err
	}
	existingDoc := collection.FindOne(ctx, bson.D{
		{Key: "_id", Value: id},
		{Key: "app_id", Value: appMeta.ID},
		{Key: "version", Value: ctxQuery["version"].(string)},
	})
	if errors.Is(existingDoc.Err(), mongo.ErrNoDocuments) {
		return nil, false, nil
	}
	if existingDoc.Err() != nil {
		return nil, false, existingDoc.Err()
	}

	var appData model.SpecificApp
	if err := existingDoc.Decode(&appData); err != nil {
		logrus.Errorln("Error decoding appData in DeleteSpecificArtifactOfApp:", err)
		return nil, false, err
	}

	if artifactsToDelete, ok := ctxQuery["artifacts_to_delete"].([]string); ok {
		// Every index refers to the stored list, so removing one artifact must not shift the next.
		toDelete := make(map[int]struct{}, len(artifactsToDelete))
		for _, index := range artifactsToDelete {
			idx, err := strconv.Atoi(index)
			if err != nil || idx < 0 || idx >= len(appData.Artifacts) {
				logrus.Errorf("Invalid index in DeleteSpecificArtifactOfApp: %s\n", index)
				if err != nil && !errors.Is(err, strconv.ErrRange) {
					return nil, false, err
				}
				return nil, false, ErrArtifactIndexOutOfRange
			}
			if appMeta.Private && appData.Artifacts[idx].IsFeed {
				return nil, false, ErrPrivateFeedArtifactDelete
			}
			if appData.Artifacts[idx].TufSigned {
				return nil, false, ErrSignedArtifactDelete
			}
			toDelete[idx] = struct{}{}
		}
		for i, artifact := range appData.Artifacts {
			if _, ok := toDelete[i]; ok {
				links = append(links, string(artifact.Link))
			}
		}
	}

	matched, err := pullArtifactLinks(ctx, collection, id, links)
	if err != nil {
		logrus.Error(err)

		return nil, false, err
	}
	if !matched {
		return nil, false, nil
	}
	return links, true, nil
}

// pullArtifactLinks removes by link instead of $set-ing the list read earlier, which dropped an artifact
// appended in between. It reports false when the version no longer exists.
func pullArtifactLinks(ctx context.Context, collection *mongo.Collection, id primitive.ObjectID, links []string) (bool, error) {
	update := bson.D{{Key: "$set", Value: bson.D{{Key: "updated_at", Value: time.Now()}}}}
	if len(links) > 0 {
		update = append(update, bson.E{Key: "$pull", Value: bson.D{{Key: "artifacts", Value: bson.D{{Key: "link", Value: bson.D{{Key: "$in", Value: links}}}}}}})
	}
	res, err := collection.UpdateOne(ctx, bson.D{{Key: "_id", Value: id}}, update)
	if err != nil {
		return false, err
	}
	return res.MatchedCount > 0, nil
}

type Document interface{}

func (c *appRepository) DeleteDocument(collectionName string, id primitive.ObjectID, docType Document, owner string, ctx context.Context) (int64, error) {
	collection := c.client.Database(c.config.Database).Collection(collectionName)

	filter := bson.D{primitive.E{Key: "_id", Value: id}}

	// Check if the document exists and belongs to the owner
	var existingDoc bson.M
	err := collection.FindOne(ctx, filter).Decode(&existingDoc)
	if err != nil {
		if err == mongo.ErrNoDocuments {
			return 0, clientErrorf("no document found with ID %s", id)
		}
		return 0, fmt.Errorf("error retrieving document with ID %s: %s", id, err.Error())
	}

	// Get the document owner
	docOwner, ok := existingDoc["owner"].(string)
	if !ok {
		return 0, fmt.Errorf("invalid owner field in document")
	}

	// Check if the user is a team user
	var teamUser model.TeamUser
	err = c.callerTeamUser(ctx, &teamUser)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return 0, err
	}

	// Determine the keyType based on the document type
	var keyType string
	switch docType.(type) {
	case *model.App:
		keyType = "app"
	case *model.Channel:
		keyType = "channel"
	case *model.Platform:
		keyType = "platform"
	case *model.Arch:
		keyType = "arch"
	default:
		return 0, fmt.Errorf("unsupported document type")
	}

	// If user is a team user, check if they have permission to delete this resource
	if err == nil {
		// User is a team user, check if the document belongs to their admin
		if docOwner != teamUser.Owner {
			return 0, accessDenied("you don't have permission to delete this %s", keyType)
		}

		// Check if the user has specific permissions for this resource type
		var hasPermission bool
		switch keyType {
		case "channel":
			hasPermission = teamUser.Permissions.Channels.Delete
			// Additional check for channels - verify if the channel is in allowed channels
			if hasPermission {
				// Get the channel ID from the document
				channelID := id.Hex()

				// Check if the channel is in the allowed channels list
				channelAllowed := false
				for _, allowedChannelID := range teamUser.Permissions.Channels.Allowed {
					if allowedChannelID == channelID {
						channelAllowed = true
						break
					}
				}

				if !channelAllowed {
					return 0, accessDenied("you don't have permission to delete this channel as it's not in your allowed channels list")
				}
			}
		case "platform":
			hasPermission = teamUser.Permissions.Platforms.Delete
			// Additional check for platforms - verify if the platform is in allowed platforms
			if hasPermission {
				// Get the platform ID from the document
				platformID := id.Hex()

				// Check if the platform is in the allowed platforms list
				platformAllowed := false
				for _, allowedPlatformID := range teamUser.Permissions.Platforms.Allowed {
					if allowedPlatformID == platformID {
						platformAllowed = true
						break
					}
				}

				if !platformAllowed {
					return 0, accessDenied("you don't have permission to delete this platform as it's not in your allowed platforms list")
				}
			}
		case "arch":
			hasPermission = teamUser.Permissions.Archs.Delete
			// Additional check for archs - verify if the arch is in allowed archs
			if hasPermission {
				// Get the arch ID from the document
				archID := id.Hex()

				// Check if the arch is in the allowed archs list
				archAllowed := false
				for _, allowedArchID := range teamUser.Permissions.Archs.Allowed {
					if allowedArchID == archID {
						archAllowed = true
						break
					}
				}

				if !archAllowed {
					return 0, accessDenied("you don't have permission to delete this arch as it's not in your allowed archs list")
				}
			}
		case "app":
			hasPermission = teamUser.Permissions.Apps.Delete
			// Additional check for apps - verify if the app is in allowed apps
			if hasPermission {
				// Get the app ID from the document
				appID := id.Hex()

				// Check if the app is in the allowed apps list
				appAllowed := false
				for _, allowedAppID := range teamUser.Permissions.Apps.Allowed {
					if allowedAppID == appID {
						appAllowed = true
						break
					}
				}

				if !appAllowed {
					return 0, accessDenied("you don't have permission to delete this app as it's not in your allowed apps list")
				}
			}
		}

		if !hasPermission {
			return 0, accessDenied("you don't have permission to delete this %s", keyType)
		}
	} else {
		// User is not a team user, check if they own the document
		if docOwner != owner {
			return 0, accessDenied("you don't have permission to delete this %s", keyType)
		}
	}

	// Retrieve the document before deletion for further processing
	err = collection.FindOne(ctx, filter).Decode(docType)
	if err != nil {
		return 0, fmt.Errorf("error retrieving document with ID %s: %s", id, err.Error())
	}

	var relatedFilter bson.D

	switch docType.(type) {
	case *model.App:
		relatedFilter = bson.D{primitive.E{Key: "app_id", Value: id}}
	case *model.Channel:
		relatedFilter = bson.D{primitive.E{Key: "channel_id", Value: id}}
	case *model.Platform:
		relatedFilter = bson.D{
			primitive.E{Key: "artifacts", Value: bson.D{
				primitive.E{Key: "$elemMatch", Value: bson.D{primitive.E{Key: "platform", Value: id}}},
			}},
		}
	case *model.Arch:
		relatedFilter = bson.D{
			primitive.E{Key: "artifacts", Value: bson.D{
				primitive.E{Key: "$elemMatch", Value: bson.D{primitive.E{Key: "arch", Value: id}}},
			}},
		}
	default:
		return 0, fmt.Errorf("unsupported document type")
	}

	checkRelatedApps := c.client.Database(c.config.Database).Collection("apps")

	var foundDoc bson.M

	err = checkRelatedApps.FindOne(ctx, relatedFilter).Decode(&foundDoc)
	if err == nil {
		return 0, clientErrorf("you can't delete this item because it is related to other items")
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return 0, fmt.Errorf("find items related to %s %s: %w", keyType, id.Hex(), err)
	}

	deleteResult, err := collection.DeleteOne(ctx, filter)
	if err != nil {
		logrus.Errorf("error deleting document with ID %s: %s", id, err.Error())
		return 0, err
	}

	// After successful deletion, remove the resource ID from all team users' allowed lists
	if deleteResult.DeletedCount > 0 {
		if err := c.deleteDownloadTokens(ctx, keyType, id); err != nil {
			logrus.Errorf("Error deleting download tokens of %s %s: %v", keyType, id.Hex(), err)
		}
		if err := c.deleteReportKeys(ctx, keyType, id); err != nil {
			logrus.Errorf("Error deleting report keys of %s %s: %v", keyType, id.Hex(), err)
		}
		if keyType == "app" {
			c.deleteAppWebhooks(ctx, id)
		}

		// Get the resource ID as a string
		resourceID := id.Hex()

		teamUsersCollection := c.client.Database(c.config.Database).Collection("team_users")
		// Find all team users
		cursor, err := teamUsersCollection.Find(ctx, bson.M{})
		if err != nil {
			logrus.Errorf("Error finding team users: %v", err)
			return deleteResult.DeletedCount, nil // Continue with deletion success
		}
		defer cursor.Close(ctx)

		// Update each team user's permissions
		for cursor.Next(ctx) {
			var teamUser model.TeamUser
			if err := cursor.Decode(&teamUser); err != nil {
				logrus.Errorf("Error decoding team user: %v", err)
				continue
			}

			// Check if the team user has this resource in their allowed list
			var updated bool
			var updatedPermissions model.Permissions = teamUser.Permissions

			switch keyType {
			case "channel":
				// Remove the channel ID from the allowed channels list
				for i, allowedID := range teamUser.Permissions.Channels.Allowed {
					if allowedID == resourceID {
						// Remove the ID from the slice
						updatedPermissions.Channels.Allowed = append(
							teamUser.Permissions.Channels.Allowed[:i],
							teamUser.Permissions.Channels.Allowed[i+1:]...,
						)
						updated = true
						break
					}
				}
			case "platform":
				// Remove the platform ID from the allowed platforms list
				for i, allowedID := range teamUser.Permissions.Platforms.Allowed {
					if allowedID == resourceID {
						// Remove the ID from the slice
						updatedPermissions.Platforms.Allowed = append(
							teamUser.Permissions.Platforms.Allowed[:i],
							teamUser.Permissions.Platforms.Allowed[i+1:]...,
						)
						updated = true
						break
					}
				}
			case "arch":
				// Remove the arch ID from the allowed archs list
				for i, allowedID := range teamUser.Permissions.Archs.Allowed {
					if allowedID == resourceID {
						// Remove the ID from the slice
						updatedPermissions.Archs.Allowed = append(
							teamUser.Permissions.Archs.Allowed[:i],
							teamUser.Permissions.Archs.Allowed[i+1:]...,
						)
						updated = true
						break
					}
				}
			case "app":
				// Remove the app ID from the allowed apps list
				for i, allowedID := range teamUser.Permissions.Apps.Allowed {
					if allowedID == resourceID {
						// Remove the ID from the slice
						updatedPermissions.Apps.Allowed = append(
							teamUser.Permissions.Apps.Allowed[:i],
							teamUser.Permissions.Apps.Allowed[i+1:]...,
						)
						updated = true
						break
					}
				}
			}

			// If the permissions were updated, update the team user in the database
			if updated {
				update := bson.M{"$set": bson.M{"permissions": updatedPermissions}}
				_, err := teamUsersCollection.UpdateOne(
					ctx,
					bson.M{"_id": teamUser.ID},
					update,
				)
				if err != nil {
					logrus.Errorf("Error updating team user permissions: %v", err)
				}
			}
		}
	}

	return deleteResult.DeletedCount, nil
}

func (c *appRepository) DeleteChannel(id primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	var channel model.Channel
	return c.DeleteDocument("apps_meta", id, &channel, owner, ctx)
}

func (c *appRepository) DeletePlatform(id primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	var platform model.Platform
	return c.DeleteDocument("apps_meta", id, &platform, owner, ctx)
}

func (c *appRepository) DeleteArch(id primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	var arch model.Arch
	return c.DeleteDocument("apps_meta", id, &arch, owner, ctx)
}

func (c *appRepository) DeleteApp(id primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	var app model.App
	return c.DeleteDocument("apps_meta", id, &app, owner, ctx)
}

// deleteAppWebhooks drops the webhooks of a deleted app and their deliveries, pending ones
// included, so nothing more is sent on its behalf.
func (c *appRepository) deleteAppWebhooks(ctx context.Context, appID primitive.ObjectID) {
	database := c.client.Database(c.config.Database)
	for _, collection := range []string{"webhooks", "webhook_deliveries"} {
		result, err := database.Collection(collection).DeleteMany(ctx, bson.M{"app_id": appID})
		if err != nil {
			logrus.Debugf("Failed to delete %s of app %s: %v", collection, appID.Hex(), err)
			continue
		}
		logrus.Debugf("Deleted %d %s of app %s", result.DeletedCount, collection, appID.Hex())
	}
}

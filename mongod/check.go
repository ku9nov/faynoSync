package mongod

import (
	"context"
	"errors"
	"faynoSync/server/model"
	"faynoSync/server/utils"
	"faynoSync/server/utils/updaters"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/go-version"
	"github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

func (c *appRepository) Get(ctx context.Context, limit int64, owner string) ([]*model.SpecificAppWithoutIDs, error) {
	collection := c.client.Database(c.config.Database).Collection("apps")
	basePipeline := c.getBasePipeline()
	pipeline := mongo.Pipeline{
		bson.D{{Key: "$match", Value: bson.M{
			"app_id": bson.M{"$exists": true},
			"owner":  owner,
		}}},
	}
	pipeline = append(pipeline, basePipeline...)
	pipeline = append(pipeline, bson.D{{Key: "$limit", Value: limit}})

	cur, err := collection.Aggregate(ctx, pipeline)
	if err != nil {
		logrus.Error("Aggregation failed: ", err)
		return nil, err
	}
	defer cur.Close(ctx)
	return c.processApps(cur, ctx)
}

// version without the field means full rollout.
func rolloutPercentOf(percent *int) int {
	if percent == nil {
		return 100
	}
	return *percent
}

func (c *appRepository) GetAppByName(appName string, ctx context.Context, page, limit int64, owner string, filters map[string]interface{}) (*model.PaginatedResponse, error) {
	var appMeta appMetaDoc
	metaCollection := c.client.Database(c.config.Database).Collection("apps_meta")
	metaFilter := bson.D{
		{Key: "app_name", Value: appName},
		{Key: "owner", Value: owner},
	}

	// Check if the user is a team user
	var teamUser model.TeamUser
	err := c.callerTeamUser(ctx, &teamUser)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return nil, err
	}

	// If user is a team user, we need to check their permissions
	if err == nil {
		logrus.Debugf("User %s is a team user owned by %s", owner, teamUser.Owner)
		// Update the meta filter to use the team user's owner
		metaFilter = bson.D{
			{Key: "app_name", Value: appName},
			{Key: "owner", Value: teamUser.Owner},
		}

		// Check if the user has any allowed apps
		if len(teamUser.Permissions.Apps.Allowed) == 0 {
			return nil, accessDenied("you don't have permission to access any apps")
		}
	}

	err = metaCollection.FindOne(ctx, metaFilter).Decode(&appMeta)
	if err != nil {
		return nil, utils.ErrAppNotFound
	}

	// If user is a team user, verify the app is in their allowed list
	if teamUser.Username != "" {
		appID := appMeta.ID.Hex()
		appAllowed := false
		for _, allowedAppID := range teamUser.Permissions.Apps.Allowed {
			if allowedAppID == appID {
				appAllowed = true
				break
			}
		}

		if !appAllowed {
			return nil, accessDenied("you don't have permission to access this app")
		}
	}

	collection := c.client.Database(c.config.Database).Collection("apps")

	// Determine the owner for the pipeline
	pipelineOwner := owner
	if teamUser.Username != "" {
		pipelineOwner = teamUser.Owner
	}

	// Build the match stage with filters
	matchStage := bson.M{
		"app_id": appMeta.ID,
		"owner":  pipelineOwner,
	}

	// Add filters to match stage if they exist
	for key, value := range filters {
		switch key {
		case "channel":
			// For channel, we need to get the channel_id from apps_meta
			var channelMeta struct {
				ID primitive.ObjectID `bson:"_id"`
			}
			err := metaCollection.FindOne(ctx, bson.M{
				"channel_name": value,
				"owner":        pipelineOwner,
			}).Decode(&channelMeta)
			if errors.Is(err, mongo.ErrNoDocuments) {
				return nil, clientErrorf("channel not found in apps_meta collection")
			}
			if err != nil {
				return nil, fmt.Errorf("find channel in apps_meta collection: %w", err)
			}
			matchStage["channel_id"] = channelMeta.ID
		case "published", "critical":
			matchStage[key] = value
		case "platform", "arch":
			// For platform and arch, we need to get the ObjectID first
			var meta struct {
				ID primitive.ObjectID `bson:"_id"`
			}
			metaKey := "platform_name"
			if key == "arch" {
				metaKey = "arch_id"
			}
			err := metaCollection.FindOne(ctx, bson.M{
				metaKey: value,
				"owner": pipelineOwner,
			}).Decode(&meta)
			if errors.Is(err, mongo.ErrNoDocuments) {
				return nil, clientErrorf("%s not found in apps_meta collection", key)
			}
			if err != nil {
				return nil, fmt.Errorf("find %s in apps_meta collection: %w", key, err)
			}

			// Add the filter to the artifacts array
			if matchStage["artifacts"] == nil {
				matchStage["artifacts"] = bson.M{
					"$elemMatch": bson.M{
						key: meta.ID,
					},
				}
			} else {
				// If we already have an $elemMatch, add to it
				elemMatch := matchStage["artifacts"].(bson.M)["$elemMatch"].(bson.M)
				elemMatch[key] = meta.ID
			}
		}
	}

	countPipeline := mongo.Pipeline{
		bson.D{{Key: "$match", Value: matchStage}},
		bson.D{{Key: "$count", Value: "total"}},
	}
	countCursor, err := collection.Aggregate(ctx, countPipeline)
	if err != nil {
		logrus.Errorf("Error during count aggregation: %v", err)
		return nil, err
	}
	defer countCursor.Close(ctx)

	var countResult struct {
		Total int64 `bson:"total"`
	}
	if countCursor.Next(ctx) {
		if err := countCursor.Decode(&countResult); err != nil {
			logrus.Errorf("Error decoding count result: %v", err)
			return nil, err
		}
	}
	total := countResult.Total

	basePipeline := c.getBasePipeline()
	pipeline := mongo.Pipeline{
		bson.D{{Key: "$match", Value: matchStage}},
	}
	pipeline = append(pipeline, basePipeline...)
	pipeline = append(pipeline,
		bson.D{{Key: "$skip", Value: (page - 1) * limit}},
		bson.D{{Key: "$limit", Value: limit}},
	)

	cur, err := collection.Aggregate(ctx, pipeline)
	if err != nil {
		logrus.Errorf("Error during aggregation: %v", err)
		return nil, err
	}
	defer cur.Close(ctx)
	items, err := c.processApps(cur, ctx)
	if err != nil {
		logrus.Errorf("Error processing apps: %v", err)
		return nil, err
	}

	return &model.PaginatedResponse{
		Items: items,
		Total: total,
		Page:  page,
		Limit: limit,
	}, nil
}

func (c *appRepository) CheckRequiredMigrationStep(ctx context.Context, collection *mongo.Collection, appID primitive.ObjectID, currentVersion, latestVersion string, channelID, platformID, archID primitive.ObjectID) (string, error) {
	logrus.Debugf("Checking required migration step for app_id: %s, current_version: %s, latest_version: %s", appID, currentVersion, latestVersion)
	filter := bson.D{
		{Key: "app_id", Value: appID},
		{Key: "required_intermediate", Value: true},
		{Key: "published", Value: true},
		{Key: "channel_id", Value: channelID},
		{Key: "artifacts", Value: bson.D{
			{Key: "$elemMatch", Value: bson.D{
				{Key: "platform", Value: platformID},
				{Key: "arch", Value: archID},
			}},
		}},
	}

	cursor, err := collection.Find(ctx, filter)
	if err != nil {
		return "", err
	}
	defer cursor.Close(ctx)

	var requiredSteps []string
	latestVer := version.Must(version.NewVersion(latestVersion))
	currentVer := version.Must(version.NewVersion(currentVersion))

	for cursor.Next(ctx) {
		var v struct {
			Version string `bson:"version"`
		}
		if err := cursor.Decode(&v); err != nil {
			continue
		}
		stepVer := version.Must(version.NewVersion(v.Version))

		if stepVer.GreaterThan(currentVer) && !stepVer.GreaterThan(latestVer) {
			requiredSteps = append(requiredSteps, v.Version)
		}
	}
	if err := cursor.Err(); err != nil {
		return "", err
	}

	if len(requiredSteps) > 0 {
		// Sort versions to get the first required intermediate version
		sort.Slice(requiredSteps, func(i, j int) bool {
			vi := version.Must(version.NewVersion(requiredSteps[i]))
			vj := version.Must(version.NewVersion(requiredSteps[j]))
			return vi.LessThan(vj)
		})
		return requiredSteps[0], nil
	}

	return "", nil
}

func (c *appRepository) CheckLatestVersion(appName, currentVersion, channelName, platformName, archName string, ctx context.Context, owner string) (CheckResult, error) {
	collection := c.client.Database(c.config.Database).Collection("apps")
	metaCollection := c.client.Database(c.config.Database).Collection("apps_meta")

	var appMeta struct {
		ID      primitive.ObjectID `bson:"_id"`
		CdnEdge bool               `bson:"cdn_edge,omitempty"`
	}
	var channelMeta, platformMeta, archMeta struct {
		ID primitive.ObjectID `bson:"_id"`
	}

	// Find app_id from apps_meta by app_name
	err := c.getMeta(ctx, metaCollection, "app_name", appName, &appMeta, owner)
	if err != nil {
		return CheckResult{Found: false, Artifacts: []Artifact{}}, err
	}

	// Fetch channel_id
	if channelName != "" {
		err = c.getMeta(ctx, metaCollection, "channel_name", channelName, &channelMeta, owner)
		if err != nil {
			return CheckResult{Found: false, Artifacts: []Artifact{}}, err
		}
		logrus.Debugf("Found channelMeta: %v", channelMeta)
	}

	// Fetch platform_id
	if platformName != "" {
		err = c.getMeta(ctx, metaCollection, "platform_name", platformName, &platformMeta, owner)
		if err != nil {
			return CheckResult{Found: false, Artifacts: []Artifact{}}, err
		}
		logrus.Debugf("Found platformMeta: %v", platformMeta)
	}

	// Fetch arch_id
	if archName != "" {
		err = c.getMeta(ctx, metaCollection, "arch_id", archName, &archMeta, owner)
		if err != nil {
			return CheckResult{Found: false, Artifacts: []Artifact{}}, err
		}
		logrus.Debugf("Found archMeta: %v", archMeta)
	}
	// Define the filter based on app_id and optional channel
	filter := bson.D{
		{Key: "app_id", Value: appMeta.ID},
		{Key: "published", Value: true},
		{
			Key: "artifacts", Value: bson.D{
				{Key: "$elemMatch", Value: bson.D{
					{Key: "platform", Value: platformMeta.ID},
					{Key: "arch", Value: archMeta.ID},
				}},
			},
		},
	}

	if channelName != "" {
		filter = append(filter, bson.E{Key: "channel_id", Value: channelMeta.ID})
	}

	// Create an aggregation pipeline to sort by version and updated_at
	// Use only bson.D for correct results
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: filter}},
	}
	pipeline = append(pipeline, c.sortVersionPipeline()...)
	logrus.Debug("MongoDB Filter: ", filter)
	logrus.Debug("MongoDB Pipeline: ", pipeline)
	// Execute the aggregation pipeline
	cursor, err := collection.Aggregate(ctx, pipeline)
	if err != nil {
		return CheckResult{Found: false, Artifacts: []Artifact{}}, err
	}
	defer cursor.Close(ctx)

	// Decode the result
	var latestApp *model.SpecificApp
	if cursor.Next(ctx) {
		err := cursor.Decode(&latestApp)
		if err != nil {
			return CheckResult{Found: false, Artifacts: []Artifact{}}, err
		}
		logrus.Debug("Latest app: ", latestApp)
		latestAppVersion, err := version.NewVersion(latestApp.Version)
		if err != nil {
			return CheckResult{Found: false, Artifacts: []Artifact{}}, err
		}

		requestedVersion, err := version.NewVersion(currentVersion)
		if err != nil {
			return CheckResult{Found: false, Artifacts: []Artifact{}}, clientErrorf("%v", err)
		}

		// Check for required migration steps
		requiredIntermediate, err := c.CheckRequiredMigrationStep(ctx, collection, appMeta.ID, currentVersion, latestApp.Version, channelMeta.ID, platformMeta.ID, archMeta.ID)
		if err != nil {
			logrus.Errorf("Error checking required migration steps: %v", err)
			return CheckResult{Found: false, Artifacts: []Artifact{}}, err
		}

		var artifacts []Artifact
		var changelog []Changelog
		logrus.Debugf("Required intermediate: %v", requiredIntermediate)
		// If there's a required intermediate, get its details
		if requiredIntermediate != "" {
			// Find the required intermediate version details
			var requiredApp model.SpecificApp
			err := collection.FindOne(ctx, bson.M{
				"app_id":    appMeta.ID,
				"version":   requiredIntermediate,
				"published": true,
			}).Decode(&requiredApp)
			if err != nil {
				return CheckResult{Found: false, Artifacts: []Artifact{}}, fmt.Errorf("find required intermediate version %s: %w", requiredIntermediate, err)
			}

			// Convert requiredApp.Changelog to []Changelog
			changelog = make([]Changelog, len(requiredApp.Changelog))
			for i, entry := range requiredApp.Changelog {
				changelog[i] = Changelog{
					Changes: entry.Changes,
				}
			}
			// Get artifacts for required version, filtered by platform and arch
			for _, artifact := range requiredApp.Artifacts {
				if artifact.Platform == platformMeta.ID && artifact.Arch == archMeta.ID {
					artifacts = append(artifacts, Artifact{
						Link:      artifact.Link,
						Package:   artifact.Package,
						Signature: artifact.Signature,
					})
				}
			}
			return CheckResult{
				Found:                  true,
				CdnEdge:                appMeta.CdnEdge,
				Artifacts:              artifacts,
				Changelog:              changelog,
				Critical:               requiredApp.Critical,
				IsRequiredIntermediate: true,
				RolloutPercent:         rolloutPercentOf(requiredApp.RolloutPercent),
				RolloutSeed:            requiredApp.RolloutSeed,
			}, nil
		}

		// If no required step, proceed with normal flow
		// Convert latestApp.Changelog to []Changelog
		changelog = make([]Changelog, len(latestApp.Changelog))
		for i, entry := range latestApp.Changelog {
			changelog[i] = Changelog{
				Changes: entry.Changes,
			}
		}
		// Filter artifacts by platform and arch, then iterate through filtered artifacts
		var filteredArtifacts []Artifact
		for _, artifact := range latestApp.Artifacts {
			if artifact.Platform == platformMeta.ID && artifact.Arch == archMeta.ID {
				filteredArtifacts = append(filteredArtifacts, Artifact{
					Link:      artifact.Link,
					Package:   artifact.Package,
					Signature: artifact.Signature,
				})
			}
		}
		artifacts = filteredArtifacts
		if requestedVersion.Equal(latestAppVersion) {
			return CheckResult{Found: false, CdnEdge: appMeta.CdnEdge, Artifacts: artifacts, LatestVersion: latestApp.Version}, nil
		} else if requestedVersion.GreaterThan(latestAppVersion) {
			return CheckResult{Found: false, CdnEdge: appMeta.CdnEdge, Artifacts: artifacts, Changelog: changelog, Critical: latestApp.Critical, PossibleRollback: true, LatestVersion: latestApp.Version}, nil
		} else {
			return CheckResult{Found: true, CdnEdge: appMeta.CdnEdge, Artifacts: artifacts, Changelog: changelog, Critical: latestApp.Critical, LatestVersion: latestApp.Version, RolloutPercent: rolloutPercentOf(latestApp.RolloutPercent), RolloutSeed: latestApp.RolloutSeed}, nil
		}

	}
	if err := cursor.Err(); err != nil {
		return CheckResult{Found: false, Artifacts: []Artifact{}}, err
	}
	return CheckResult{Found: false, Artifacts: []Artifact{}}, clientErrorf("no matching documents found for app_name: %s", appName)
}

// FetchLatestVersionOfApp returns, per (platform, arch), the newest fully rolled out
// published version that still has matching installers. Filtering happens before the
// version pick, so a release that skips a platform or a package type never hides the
// previous one; packageType is the API form ("dmg", "no-extension"), empty for any.
func (c *appRepository) FetchLatestVersionOfApp(appName, channel, platform, arch, packageType string, ctx context.Context, owner string) ([]model.LatestDownload, error) {
	var appMeta appMetaDoc
	metaCollection := c.client.Database(c.config.Database).Collection("apps_meta")
	metaFilter := bson.D{{Key: "app_name", Value: appName}, {Key: "owner", Value: owner}}
	err := metaCollection.FindOne(ctx, metaFilter).Decode(&appMeta)
	if err != nil {
		return nil, utils.ErrAppNotFound
	}
	var channelMeta struct {
		ID primitive.ObjectID `bson:"_id"`
	}
	if channel != "" {
		channelFilter := bson.D{{Key: "channel_name", Value: channel}, {Key: "owner", Value: owner}}
		err := metaCollection.FindOne(ctx, channelFilter).Decode(&channelMeta)
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrChannelNotFound
		}
		if err != nil {
			return nil, fmt.Errorf("find channel: %w", err)
		}
	}
	collection := c.client.Database(c.config.Database).Collection("apps")
	matchFilter := bson.M{
		"app_id":          appMeta.ID,
		"published":       true,
		"owner":           owner,
		"rollout_percent": bson.M{"$not": bson.M{"$lt": 100}},
	}

	if channel != "" {
		matchFilter["channel_id"] = channelMeta.ID
	}

	nonInstaller := make([]string, 0, len(updaters.NonInstallerPackages))
	for _, pkg := range updaters.NonInstallerPackages {
		nonInstaller = append(nonInstaller, regexp.QuoteMeta(pkg))
	}
	artifactFilter := bson.A{
		bson.M{"artifacts.is_feed": bson.M{"$ne": true}},
		bson.M{"artifacts.package": bson.M{"$not": primitive.Regex{Pattern: `^\.(` + strings.Join(nonInstaller, "|") + `)$`, Options: "i"}}},
	}
	if platform != "" {
		var platformMeta metaIDDoc
		if err := metaCollection.FindOne(ctx, bson.D{{Key: "platform_name", Value: platform}, {Key: "owner", Value: owner}}).Decode(&platformMeta); err != nil {
			logrus.Debugf("Platform %s not found for /apps/latest: %v", platform, err)
			return nil, nil
		}
		artifactFilter = append(artifactFilter, bson.M{"artifacts.platform": platformMeta.ID})
	}
	if arch != "" {
		var archMeta metaIDDoc
		if err := metaCollection.FindOne(ctx, bson.D{{Key: "arch_id", Value: arch}, {Key: "owner", Value: owner}}).Decode(&archMeta); err != nil {
			logrus.Debugf("Arch %s not found for /apps/latest: %v", arch, err)
			return nil, nil
		}
		artifactFilter = append(artifactFilter, bson.M{"artifacts.arch": archMeta.ID})
	}
	if packageType != "" {
		storedPackage := "." + packageType
		if packageType == "no-extension" {
			storedPackage = ""
		}
		artifactFilter = append(artifactFilter, bson.M{"artifacts.package": storedPackage})
	}

	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: matchFilter}},
		{{Key: "$unwind", Value: "$artifacts"}},
		{{Key: "$match", Value: bson.M{"$and": artifactFilter}}},
		{{Key: "$group", Value: bson.M{
			"_id":       bson.M{"id": "$_id", "platform": "$artifacts.platform", "arch": "$artifacts.arch"},
			"version":   bson.M{"$first": "$version"},
			"artifacts": bson.M{"$push": "$artifacts"},
		}}},
	}
	pipeline = append(pipeline, versionSortStages()...)
	pipeline = append(pipeline,
		bson.D{{Key: "$group", Value: bson.M{
			"_id":       bson.M{"platform": "$_id.platform", "arch": "$_id.arch"},
			"version":   bson.M{"$first": "$version"},
			"artifacts": bson.M{"$first": "$artifacts"},
		}}},
		bson.D{{Key: "$lookup", Value: bson.M{"from": "apps_meta", "localField": "_id.platform", "foreignField": "_id", "as": "platform_meta"}}},
		bson.D{{Key: "$lookup", Value: bson.M{"from": "apps_meta", "localField": "_id.arch", "foreignField": "_id", "as": "arch_meta"}}},
		bson.D{{Key: "$unwind", Value: bson.M{"path": "$platform_meta", "preserveNullAndEmptyArrays": true}}},
		bson.D{{Key: "$unwind", Value: bson.M{"path": "$arch_meta", "preserveNullAndEmptyArrays": true}}},
		bson.D{{Key: "$project", Value: bson.M{
			"_id":       0,
			"platform":  "$platform_meta.platform_name",
			"arch":      "$arch_meta.arch_id",
			"version":   1,
			"artifacts": 1,
		}}},
	)

	logrus.Debug("MongoDB Pipeline: ", pipeline)

	cur, err := collection.Aggregate(ctx, pipeline)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var downloads []model.LatestDownload
	if err := cur.All(ctx, &downloads); err != nil {
		return nil, err
	}
	return downloads, nil
}

func (c *appRepository) FetchAppByID(appID primitive.ObjectID, ctx context.Context) ([]*model.SpecificAppWithoutIDs, error) {
	collection := c.client.Database(c.config.Database).Collection("apps")

	matchFilter := bson.M{"_id": appID}

	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: matchFilter}},
	}
	basePipeline := c.getBasePipeline()
	pipeline = append(pipeline, basePipeline...)

	logrus.Debug("MongoDB Pipeline for FetchAppByID: ", pipeline)

	cur, err := collection.Aggregate(ctx, pipeline)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	return c.processApps(cur, ctx)
}

func (c *appRepository) getMeta(ctx context.Context, metaCollection *mongo.Collection, key, value string, result interface{}, owner string) error {
	filter := bson.D{{Key: key, Value: value}, {Key: "owner", Value: owner}}
	err := metaCollection.FindOne(ctx, filter).Decode(result)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return clientErrorf("%s not found in apps_meta collection", key)
	}
	if err != nil {
		return fmt.Errorf("find %s in apps_meta collection: %w", key, err)
	}
	return nil
}

func (c *appRepository) processApps(cur *mongo.Cursor, ctx context.Context) ([]*model.SpecificAppWithoutIDs, error) {
	var apps []*model.SpecificAppWithoutIDs
	for cur.Next(ctx) {
		var tempApp model.SpecificAppWithoutIDs
		if err := cur.Decode(&tempApp); err != nil {
			logrus.Error(err)
			return nil, err
		}
		app := &model.SpecificAppWithoutIDs{
			ID:             tempApp.ID,
			AppName:        tempApp.AppName,
			Version:        tempApp.Version,
			Channel:        tempApp.Channel,
			Published:      tempApp.Published,
			Critical:       tempApp.Critical,
			Intermediate:   tempApp.Intermediate,
			Artifacts:      tempApp.Artifacts,
			Changelog:      tempApp.Changelog,
			UpdatedAt:      tempApp.UpdatedAt,
			RolloutPercent: tempApp.RolloutPercent,
		}
		apps = append(apps, app)
	}
	return apps, cur.Err()
}

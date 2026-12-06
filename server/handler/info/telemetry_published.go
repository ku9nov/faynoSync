package info

import (
	"context"
	"faynoSync/mongod"

	"github.com/hashicorp/go-version"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// An empty channel stands for a check sent without one, which CheckLatestVersion compares with every channel.
type publishedKey struct {
	app, channel, platform, arch string
}

type newestVersions map[publishedKey]*version.Version

// Parsed device versions; nil for one that does not parse.
type versionCache map[string]*version.Version

type publishedGroupID struct {
	App      primitive.ObjectID `bson:"app"`
	Channel  primitive.ObjectID `bson:"channel"`
	Platform primitive.ObjectID `bson:"platform"`
	Arch     primitive.ObjectID `bson:"arch"`
}

type publishedGroup struct {
	ID      publishedGroupID `bson:"_id"`
	Version string           `bson:"version"`
}

// loadNewestPublished returns the newest published version per app, channel, platform and arch, picked
// from the same documents CheckLatestVersion matches (published, with an artifact for the platform and
// arch) and in the same order: by the numeric dot-separated parts of the version.
func loadNewestPublished(ctx context.Context, db *mongo.Database, owner string, apps []string) (newestVersions, error) {
	meta := db.Collection("apps_meta")
	var appDocs []struct {
		ID      primitive.ObjectID `bson:"_id"`
		AppName string             `bson:"app_name"`
	}
	cur, err := meta.Find(ctx,
		bson.D{{Key: "app_name", Value: bson.D{{Key: "$in", Value: apps}}}, {Key: "owner", Value: owner}},
		options.Find().SetProjection(bson.D{{Key: "app_name", Value: 1}}))
	if err != nil {
		return nil, err
	}
	if err := cur.All(ctx, &appDocs); err != nil {
		return nil, err
	}
	if len(appDocs) == 0 {
		return nil, nil
	}
	appNames := make(map[primitive.ObjectID]string, len(appDocs))
	appIDs := make([]primitive.ObjectID, 0, len(appDocs))
	for _, doc := range appDocs {
		appNames[doc.ID] = doc.AppName
		appIDs = append(appIDs, doc.ID)
	}

	// The newest version is picked in Mongo, so one document per (channel, platform, arch) comes back
	// instead of every version. Lenient, because one version that is not a number in any of the apps
	// would otherwise fail the read for all of them.
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.D{{Key: "app_id", Value: bson.D{{Key: "$in", Value: appIDs}}}, {Key: "published", Value: true}}}},
		{{Key: "$project", Value: bson.D{
			{Key: "app_id", Value: 1}, {Key: "channel_id", Value: 1}, {Key: "version", Value: 1},
			{Key: "artifacts.platform", Value: 1}, {Key: "artifacts.arch", Value: 1},
		}}},
	}
	pipeline = append(pipeline, mongod.LenientVersionSortStages()...)
	pipeline = append(pipeline,
		bson.D{{Key: "$unwind", Value: "$artifacts"}},
		bson.D{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: bson.D{{Key: "app", Value: "$app_id"}, {Key: "channel", Value: "$channel_id"}, {Key: "platform", Value: "$artifacts.platform"}, {Key: "arch", Value: "$artifacts.arch"}}},
			{Key: "version", Value: bson.D{{Key: "$first", Value: "$version"}}},
		}}},
	)
	cur, err = db.Collection("apps").Aggregate(ctx, pipeline)
	if err != nil {
		return nil, err
	}
	var groups []publishedGroup
	if err := cur.All(ctx, &groups); err != nil {
		return nil, err
	}

	idSet := map[primitive.ObjectID]struct{}{}
	for _, g := range groups {
		for _, id := range []primitive.ObjectID{g.ID.Channel, g.ID.Platform, g.ID.Arch} {
			if !id.IsZero() {
				idSet[id] = struct{}{}
			}
		}
	}
	names := make(map[primitive.ObjectID]string, len(idSet))
	if len(idSet) > 0 {
		ids := make([]primitive.ObjectID, 0, len(idSet))
		for id := range idSet {
			ids = append(ids, id)
		}
		var metaDocs []struct {
			ID       primitive.ObjectID `bson:"_id"`
			Channel  string             `bson:"channel_name"`
			Platform string             `bson:"platform_name"`
			Arch     string             `bson:"arch_id"`
		}
		cur, err = meta.Find(ctx,
			bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: ids}}}, {Key: "owner", Value: owner}},
			options.Find().SetProjection(bson.D{{Key: "channel_name", Value: 1}, {Key: "platform_name", Value: 1}, {Key: "arch_id", Value: 1}}))
		if err != nil {
			return nil, err
		}
		if err := cur.All(ctx, &metaDocs); err != nil {
			return nil, err
		}
		for _, doc := range metaDocs {
			switch {
			case doc.Channel != "":
				names[doc.ID] = doc.Channel
			case doc.Platform != "":
				names[doc.ID] = doc.Platform
			case doc.Arch != "":
				names[doc.ID] = doc.Arch
			}
		}
	}
	return foldNewestPublished(groups, appNames, names), nil
}

// A check without a channel compares with every channel, so the empty channel gets the newest of them,
// compared the way CheckLatestVersion compares a device with its newest. A version that does not parse
// is left out: as the newest it would fail every check anyway.
func foldNewestPublished(groups []publishedGroup, appNames, names map[primitive.ObjectID]string) newestVersions {
	newest := newestVersions{}
	keep := func(key publishedKey, v *version.Version) {
		if current := newest[key]; current == nil || v.GreaterThan(current) {
			newest[key] = v
		}
	}
	for _, g := range groups {
		platform, arch := names[g.ID.Platform], names[g.ID.Arch]
		if platform == "" || arch == "" {
			continue
		}
		v, err := version.NewVersion(g.Version)
		if err != nil {
			continue
		}
		app, channel := appNames[g.ID.App], names[g.ID.Channel]
		keep(publishedKey{app: app, channel: channel, platform: platform, arch: arch}, v)
		if channel != "" {
			keep(publishedKey{app: app, platform: platform, arch: arch}, v)
		}
	}
	return newest
}

// publishedStatus is the period status of a device whose state was reported: latest when its last
// version is not older than the newest one published now for its channel, platform and arch, which is
// what checkVersion would answer today. ok is false when that cannot be told, and the device keeps the
// status it last reported.
func publishedStatus(newest newestVersions, parsed versionCache, app string, d *deviceState) (string, bool) {
	status, ver := d.fields[fieldStatus], d.fields[fieldVersion]
	platform, arch := d.fields[fieldPlatform], d.fields[fieldArch]
	if !status.set || !ver.set || !platform.set || !arch.set || len(ver.extra) > 0 || len(platform.extra) > 0 || len(arch.extra) > 0 {
		return "", false
	}
	latest := newest[publishedKey{app: app, channel: d.fields[fieldChannel].value, platform: platform.value, arch: arch.value}]
	if latest == nil {
		return "", false
	}
	v, ok := parsed[ver.value]
	if !ok {
		v, _ = version.NewVersion(ver.value)
		parsed[ver.value] = v
	}
	if v == nil {
		return "", false
	}
	if v.LessThan(latest) {
		return "outdated", true
	}
	return "latest", true
}

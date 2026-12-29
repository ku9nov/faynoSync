package mongod

import (
	"context"
	"embed"
	"errors"
	"faynoSync/server/utils"
	"fmt"
	"strings"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database/mongodb"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

const migrationCheckTimeout = 5 * time.Second

//go:embed migrations/*.json
var migrationsFS embed.FS

func newMigration(client *mongo.Client, dbName string) (*migrate.Migrate, error) {
	sourceDriver, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return nil, err
	}
	dbDriver, err := mongodb.WithInstance(client, &mongodb.Config{
		DatabaseName: dbName,
	})
	if err != nil {
		return nil, err
	}
	m, err := migrate.NewWithInstance("iofs", sourceDriver, dbName, dbDriver)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// REMOVE-IN v3.0.0: one-time check for the v2.4.0 unique_app_version_owner index; upgrades from < v2.4.0 must go through the last v2.x.
// checkDuplicateAppVersions runs before any migration so that duplicates blocking the
// unique_app_version_owner index abort the run cleanly instead of leaving it dirty.
func checkDuplicateAppVersions(ctx context.Context, database *mongo.Database) error {
	cursor, err := database.Collection("apps").Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"app_id": bson.M{"$type": "objectId"}}}},
		{{Key: "$group", Value: bson.M{
			"_id":   bson.M{"app_id": "$app_id", "version": "$version", "owner": "$owner"},
			"ids":   bson.M{"$push": "$_id"},
			"count": bson.M{"$sum": 1},
		}}},
		{{Key: "$match", Value: bson.M{"count": bson.M{"$gt": 1}}}},
	})
	if err != nil {
		return fmt.Errorf("check duplicate app versions: %w", err)
	}
	defer cursor.Close(ctx)

	var duplicates []string
	for cursor.Next(ctx) {
		var group struct {
			Key struct {
				AppID   primitive.ObjectID `bson:"app_id"`
				Version interface{}        `bson:"version"`
				Owner   interface{}        `bson:"owner"`
			} `bson:"_id"`
			IDs []primitive.ObjectID `bson:"ids"`
		}
		if err := cursor.Decode(&group); err != nil {
			return fmt.Errorf("check duplicate app versions: %w", err)
		}
		ids := make([]string, 0, len(group.IDs))
		for _, id := range group.IDs {
			ids = append(ids, id.Hex())
		}
		duplicates = append(duplicates, fmt.Sprintf("app_id=%s version=%v owner=%v documents=[%s]",
			group.Key.AppID.Hex(), group.Key.Version, group.Key.Owner, strings.Join(ids, ", ")))
	}
	if err := cursor.Err(); err != nil {
		return fmt.Errorf("check duplicate app versions: %w", err)
	}
	if len(duplicates) > 0 {
		return fmt.Errorf("found %d app versions stored in more than one document; merge or remove the extra documents manually, then re-run migrate up (no migration was applied):\n%s",
			len(duplicates), strings.Join(duplicates, "\n"))
	}
	return nil
}

func RunMigrationsUp(client *mongo.Client, dbName string) error {
	if err := checkDuplicateAppVersions(context.Background(), client.Database(dbName)); err != nil {
		return err
	}
	m, err := newMigration(client, dbName)
	if err != nil {
		return err
	}
	if err := m.Up(); err != nil {
		if !errors.Is(err, migrate.ErrNoChange) {
			return err
		}
		logrus.Infoln("No pending migrations to apply")
	} else {
		logrus.Infoln("Migrations completed")
	}
	database := client.Database(dbName)
	if err := backfillPrivateDownloads(context.Background(), database, utils.DefaultDownloadMode(viper.GetViper())); err != nil {
		return err
	}
	return backfillFeedArtifacts(context.Background(), database, viper.GetViper())
}

func RunMigrationsDown(client *mongo.Client, dbName string) error {
	m, err := newMigration(client, dbName)
	if err != nil {
		return err
	}
	if err := m.Down(); err != nil {
		if errors.Is(err, migrate.ErrNoChange) {
			logrus.Infoln("No migrations to roll back")
			return nil
		}
		return err
	}
	logrus.Infoln("Migrations rollback completed")
	return nil
}

func latestMigration() (int, error) {
	files, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return 0, err
	}
	last, err := source.Parse(files[len(files)-1].Name())
	if err != nil {
		return 0, err
	}
	return int(last.Version), nil
}

// WarnPendingMigrations only logs and never stops the server: in Docker, migrate up runs inside the started container.
func WarnPendingMigrations(database *mongo.Database) {
	latest, err := latestMigration()
	if err != nil {
		logrus.Errorf("Failed to read the migrations of this build: %v", err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), migrationCheckTimeout)
	defer cancel()
	var applied struct {
		Version int  `bson:"version"`
		Dirty   bool `bson:"dirty"`
	}
	err = database.Collection(mongodb.DefaultMigrationsCollection).FindOne(ctx, bson.M{}).Decode(&applied)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		logrus.Errorf("Failed to read the applied database migration: %v", err)
		return
	}

	switch {
	case applied.Dirty:
		logrus.Errorf("Database migration %d is dirty: it failed or is still running. If it failed, fix the cause, undo the changes it already made, set the last applied version and dirty: false in the %s collection, then run: faynoSync migrate up",
			applied.Version, mongodb.DefaultMigrationsCollection)
	case applied.Version <= 0:
		logrus.Warn("No database migrations are applied. Run: faynoSync migrate up")
	case applied.Version < latest:
		logrus.Warnf("Database migrations are behind: applied %d, this build needs %d. Run: faynoSync migrate up", applied.Version, latest)
	}
}

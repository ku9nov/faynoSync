package mongod

import (
	"context"
	"os"
	"testing"

	"github.com/golang-migrate/migrate/v4/database/mongodb"
	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

// A database of its own: MONGODB_URL_TESTS may point to one whose schema_migrations is in use.
func migrationTestDatabase(t *testing.T) *mongo.Database {
	t.Helper()
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	client, _ := ConnectToDatabase(mongoURL)
	database := client.Database("migration_check_" + primitive.NewObjectID().Hex())
	t.Cleanup(func() {
		_ = database.Drop(context.Background())
		_ = client.Disconnect(context.Background())
	})
	return database
}

func pendingMigrationLogs(t *testing.T, database *mongo.Database) []*logrus.Entry {
	t.Helper()
	previous := logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{})
	defer logrus.StandardLogger().ReplaceHooks(previous)
	hook := logrustest.NewGlobal()
	WarnPendingMigrations(database)
	return hook.AllEntries()
}

func TestWarnPendingMigrations(t *testing.T) {
	latest, err := latestMigration()
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		applied   bson.M
		wantLevel logrus.Level
		wantText  string
	}{
		{"never migrated", nil, logrus.WarnLevel, "No database migrations are applied. Run: faynoSync migrate up"},
		{"rolled back", bson.M{"version": -1, "dirty": false}, logrus.WarnLevel, "No database migrations are applied. Run: faynoSync migrate up"},
		{"behind", bson.M{"version": 20230307123500, "dirty": false}, logrus.WarnLevel, "applied 20230307123500, this build needs"},
		{"dirty", bson.M{"version": latest, "dirty": true}, logrus.ErrorLevel, "undo the changes it already made"},
		{"up to date", bson.M{"version": latest, "dirty": false}, 0, ""},
		{"newer than the build", bson.M{"version": latest + 1, "dirty": false}, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := migrationTestDatabase(t)
			if tc.applied != nil {
				_, err := database.Collection(mongodb.DefaultMigrationsCollection).InsertOne(context.Background(), tc.applied)
				require.NoError(t, err)
			}

			logs := pendingMigrationLogs(t, database)
			if tc.wantText == "" {
				assert.Empty(t, logs)
				return
			}
			require.Len(t, logs, 1)
			assert.Equal(t, tc.wantLevel, logs[0].Level)
			assert.Contains(t, logs[0].Message, tc.wantText)
		})
	}
}

func TestWarnPendingMigrations_SilentAfterMigrateUp(t *testing.T) {
	database := migrationTestDatabase(t)
	m, err := newMigration(database.Client(), database.Name())
	require.NoError(t, err)
	require.NoError(t, m.Up())

	assert.Empty(t, pendingMigrationLogs(t, database))
}

func TestWarnPendingMigrations_MongoUnavailable(t *testing.T) {
	database := migrationTestDatabase(t)
	require.NoError(t, database.Client().Disconnect(context.Background()))

	logs := pendingMigrationLogs(t, database)
	require.Len(t, logs, 1)
	assert.Equal(t, logrus.ErrorLevel, logs[0].Level)
	assert.Contains(t, logs[0].Message, "Failed to read the applied database migration")
}

package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"faynoSync/mongod"
	"faynoSync/server/handler/catalog"
	"faynoSync/server/handler/create"
	deletehandler "faynoSync/server/handler/delete"
	"faynoSync/server/handler/update"
	"faynoSync/server/model"
	"faynoSync/server/utils"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// brokenRepository fails the one method it names.
type brokenRepository struct {
	mongod.AppRepository
	method string
	err    error
}

func (r brokenRepository) fail(method string) error {
	if r.method == method {
		return r.err
	}
	return nil
}

func (r brokenRepository) CreateChannel(name, owner string, ctx context.Context) (interface{}, error) {
	if err := r.fail("CreateChannel"); err != nil {
		return nil, err
	}
	return r.AppRepository.CreateChannel(name, owner, ctx)
}

func (r brokenRepository) UpdateChannel(id primitive.ObjectID, name, owner string, ctx context.Context) (interface{}, error) {
	if err := r.fail("UpdateChannel"); err != nil {
		return nil, err
	}
	return r.AppRepository.UpdateChannel(id, name, owner, ctx)
}

func (r brokenRepository) DeleteChannel(id primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	if err := r.fail("DeleteChannel"); err != nil {
		return 0, err
	}
	return r.AppRepository.DeleteChannel(id, owner, ctx)
}

func (r brokenRepository) CreateReportKey(appID primitive.ObjectID, requester string, ctx context.Context) (string, error) {
	if err := r.fail("CreateReportKey"); err != nil {
		return "", err
	}
	return r.AppRepository.CreateReportKey(appID, requester, ctx)
}

func (r brokenRepository) DeleteReportKey(appID primitive.ObjectID, requester string, ctx context.Context) (bool, error) {
	if err := r.fail("DeleteReportKey"); err != nil {
		return false, err
	}
	return r.AppRepository.DeleteReportKey(appID, requester, ctx)
}

func (r brokenRepository) UpdateSpecificApp(id primitive.ObjectID, owner string, q map[string]interface{}, link, ext string, ctx context.Context) (mongod.VersionUpdate, error) {
	if err := r.fail("UpdateSpecificApp"); err != nil {
		return mongod.VersionUpdate{}, err
	}
	return r.AppRepository.UpdateSpecificApp(id, owner, q, link, ext, ctx)
}

func (r brokenRepository) GetAppByName(name string, ctx context.Context, page, limit int64, owner string, filters map[string]interface{}) (*model.PaginatedResponse, error) {
	if err := r.fail("GetAppByName"); err != nil {
		return nil, err
	}
	return r.AppRepository.GetAppByName(name, ctx, page, limit, owner, filters)
}

func (r brokenRepository) FetchVersionsByIDs(ids []primitive.ObjectID, owner string, ctx context.Context) ([]*model.SpecificAppWithoutIDs, error) {
	if err := r.fail("FetchVersionsByIDs"); err != nil {
		return nil, err
	}
	return r.AppRepository.FetchVersionsByIDs(ids, owner, ctx)
}

func (r brokenRepository) FetchVersionOwners(ids []primitive.ObjectID, ctx context.Context) (map[primitive.ObjectID]string, error) {
	if err := r.fail("FetchVersionOwners"); err != nil {
		return nil, err
	}
	return r.AppRepository.FetchVersionOwners(ids, ctx)
}

func (r brokenRepository) DeleteVersionsByIDs(ids []primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	if err := r.fail("DeleteVersionsByIDs"); err != nil {
		return 0, err
	}
	return r.AppRepository.DeleteVersionsByIDs(ids, owner, ctx)
}

func serveJSON(ctx context.Context, owner, body string, handle gin.HandlerFunc) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/", func(c *gin.Context) {
		c.Set("username", owner)
		c.Request = c.Request.WithContext(ctx)
	}, handle)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	return w
}

// To verify: Put err.Error() back into any of the responses; its case fails.
func TestServerErrors_HideDatabaseText(t *testing.T) {
	type request func(*testing.T, *cleanupFixture, mongod.AppRepository) *httptest.ResponseRecorder
	appID := func(t *testing.T, f *cleanupFixture) string {
		var app struct {
			ID primitive.ObjectID `bson:"_id"`
		}
		require.NoError(t, f.db.Collection("apps_meta").FindOne(f.ctx, bson.M{"app_name": f.app, "owner": f.owner}).Decode(&app))
		return app.ID.Hex()
	}
	updateReports := func(t *testing.T, f *cleanupFixture, repo mongod.AppRepository, reports string) *httptest.ResponseRecorder {
		data := map[string]any{"id": appID(t, f), "app": f.app, "reports": reports}
		return f.serve(f.ctx, http.MethodPost, "/app/update", data, nil, func(c *gin.Context) { update.UpdateApp(c, repo) })
	}
	deleteVersion := func(f *cleanupFixture, repo mongod.AppRepository, id primitive.ObjectID) *httptest.ResponseRecorder {
		return f.serve(f.ctx, http.MethodDelete, "/apps/delete?id="+id.Hex(), nil, nil, func(c *gin.Context) {
			deletehandler.DeleteSpecificVersionOfApp(c, repo, f.db, f.rdb, true)
		})
	}

	// In body, %s is the place of the text a handler may take from the error; hidden is what it says otherwise.
	for name, tt := range map[string]struct {
		method, body, hidden string
		send                 request
	}{
		"create channel": {"CreateChannel", `{"error":"%s"}`, "failed to create channel", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			return serveJSON(f.ctx, f.owner, `{"channel":"beta"}`, func(c *gin.Context) { create.CreateChannel(c, repo) })
		}},
		"create app, report key": {"CreateReportKey", `{"error":"%s"}`, "failed to create report key", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			data := map[string]any{"app": f.app + "-reports", "reports": "true"}
			return f.serve(f.ctx, http.MethodPost, "/app/create", data, nil, func(c *gin.Context) { create.CreateApp(c, repo) })
		}},
		"update channel": {"UpdateChannel", `{"error":"%s"}`, "failed to update channel", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			body := fmt.Sprintf(`{"id":%q,"channel":"beta"}`, primitive.NewObjectID().Hex())
			return serveJSON(f.ctx, f.owner, body, func(c *gin.Context) { update.UpdateChannel(c, repo) })
		}},
		"update app, new report key": {"CreateReportKey", `{"error":"%s"}`, "failed to create report key", func(t *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			return updateReports(t, f, repo, "true")
		}},
		"update app, old report key": {"DeleteReportKey", `{"error":"%s"}`, "failed to delete report key", func(t *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			_, err := f.db.Collection("apps_meta").UpdateOne(f.ctx, bson.M{"app_name": f.app, "owner": f.owner}, bson.M{"$set": bson.M{"reports": true}})
			require.NoError(t, err)
			return updateReports(t, f, repo, "false")
		}},
		"update version without files": {"UpdateSpecificApp", `{"error":"%s"}`, "failed to update app version", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			data := map[string]any{"id": primitive.NewObjectID().Hex(), "app_name": f.app, "version": "1.0.0", "channel": "stable"}
			return f.serve(f.ctx, http.MethodPost, "/apps/update", data, nil, func(c *gin.Context) {
				update.UpdateSpecificApp(c, repo, f.db, f.rdb, true)
			})
		}},
		"app by name": {"GetAppByName", `{"error":"%s"}`, "failed to fetch app", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			return f.serve(f.ctx, http.MethodGet, "/app?app_name="+f.app, nil, nil, func(c *gin.Context) { catalog.GetAppByName(c, repo, f.db) })
		}},
		"delete channel": {"DeleteChannel", `{"error":"failed to delete channel","details":"%s"}`, "internal server error", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			return f.serve(f.ctx, http.MethodDelete, "/channel/delete?id="+primitive.NewObjectID().Hex(), nil, nil, func(c *gin.Context) {
				deletehandler.DeleteChannel(c, repo)
			})
		}},
		"delete version, lookup": {"FetchVersionsByIDs", `{"error":"failed to fetch versions of app","details":"internal server error"}`, "", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			return deleteVersion(f, repo, primitive.NewObjectID())
		}},
		"delete version, owners": {"FetchVersionOwners", `{"error":"failed to check versions of app","details":"internal server error"}`, "", func(_ *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			return deleteVersion(f, repo, primitive.NewObjectID())
		}},
		"delete version": {"DeleteVersionsByIDs", `{"error":"failed to delete specific version of app","details":"internal server error"}`, "", func(t *testing.T, f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
			return deleteVersion(f, repo, f.upload(t, "1.0.0", "linux", "velopack", velopackFiles("1.0.0")...))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			takesText := strings.Contains(tt.body, "%s")
			want := tt.body
			if takesText {
				want = fmt.Sprintf(tt.body, tt.hidden)
			}
			f := newCleanupFixture(t)
			w := tt.send(t, f, brokenRepository{f.repo, tt.method, errors.New("connection to mongo.internal:27017 refused")})
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.JSONEq(t, want, w.Body.String())

			if !takesText {
				return
			}
			f = newCleanupFixture(t)
			w = tt.send(t, f, brokenRepository{f.repo, tt.method, &mongod.ClientError{Message: "written for the client"}})
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.JSONEq(t, fmt.Sprintf(tt.body, "written for the client"), w.Body.String())
		})
	}
}

// The duplicate key error of MongoDB names the collection and the index, so the reason has to come from the repository.
// To verify: Drop the IsDuplicateKeyError branch in UpdateDocument; test fails ("failed to update channel").
func TestUpdateChannel_TakenName_SaysSo(t *testing.T) {
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	client, configDB := mongod.ConnectToDatabase(mongoURL)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	configDB.Database = "taken_name_" + primitive.NewObjectID().Hex()
	db := client.Database(configDB.Database)
	t.Cleanup(func() { _ = db.Drop(context.Background()) })
	_, err := db.Collection("apps_meta").Indexes().CreateOne(context.Background(), mongo.IndexModel{
		Keys:    bson.D{{Key: "channel_name", Value: 1}, {Key: "owner", Value: 1}, {Key: "created", Value: -1}},
		Options: options.Index().SetName("channel_name_owner_sort_by_asc_created").SetUnique(true),
	})
	require.NoError(t, err)

	const owner = "admin"
	ctx := utils.WithPrincipal(context.Background(), utils.Principal{Type: utils.PrincipalAdmin, Username: owner})
	repo := mongod.NewAppRepository(&configDB, client)
	_, err = repo.CreateChannel("stable", owner, ctx)
	require.NoError(t, err)
	id, err := repo.CreateChannel("beta", owner, ctx)
	require.NoError(t, err)

	body := fmt.Sprintf(`{"id":%q,"channel":"stable"}`, id.(primitive.ObjectID).Hex())
	w := serveJSON(ctx, owner, body, func(c *gin.Context) { update.UpdateChannel(c, repo) })

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.JSONEq(t, `{"error":"channel with this name already exists"}`, w.Body.String())
}

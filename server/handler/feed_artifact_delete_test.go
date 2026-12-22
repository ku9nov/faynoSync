package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"faynoSync/server/model"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// /download resolves a private key only through an artifact record, so deleting a private
// app's feed record on its own would leave the rematerialized feed unreachable.
// To verify: In mongod DeleteSpecificArtifactOfApp drop the ErrPrivateFeedArtifactDelete check; the private case will fail (200, record removed).
func TestDeleteSpecificArtifact_PrivateFeedRefused(t *testing.T) {
	f := newHandlerFixture(t, false)
	ctx := context.Background()
	channelID, err := f.repo.CreateChannel("stable", f.owner, f.ctx)
	require.NoError(t, err)
	platformID, err := f.repo.CreatePlatform("linux", []model.Updater{{Type: "manual", Default: true}}, f.owner, f.ctx)
	require.NoError(t, err)
	archID, err := f.repo.CreateArch("x64", f.owner, f.ctx)
	require.NoError(t, err)

	cases := []struct {
		name     string
		private  bool
		wantCode int
		wantLeft int
	}{
		{name: "private app keeps its feed", private: true, wantCode: http.StatusConflict, wantLeft: 2},
		{name: "public app may delete its feed", private: false, wantCode: http.StatusOK, wantLeft: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			appName := f.owner + map[bool]string{true: "priv", false: "pub"}[tc.private]
			id, err := f.repo.CreateApp(appName, "", "", tc.private, "", false, false, false, f.owner, f.ctx)
			require.NoError(t, err)
			versionID := primitive.NewObjectID()
			_, err = f.db.Collection("apps").InsertOne(ctx, bson.M{
				"_id": versionID, "app_id": id, "owner": f.owner, "version": "1.0.0", "channel_id": channelID,
				"published": true, "updated_at": time.Now(),
				"artifacts": bson.A{
					bson.M{"link": "http://storage.invalid/app.bin", "platform": platformID, "arch": archID, "package": ".bin"},
					bson.M{"link": "http://storage.invalid/feed.json", "platform": platformID, "arch": archID, "package": ".json", "is_feed": true},
				},
			})
			require.NoError(t, err)

			w := postArtifactDelete(t, f, map[string]any{
				"id": versionID.Hex(), "app_name": appName, "version": "1.0.0", "channel": "stable", "artifacts_to_delete": []string{"1"},
			})
			require.Equal(t, tc.wantCode, w.Code, w.Body.String())
			assert.Len(t, storedArtifactLinks(t, f, versionID), tc.wantLeft)
		})
	}
}

func postArtifactDelete(t *testing.T, f handlerFixture, data map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	require.NoError(t, mw.WriteField("data", string(raw)))
	require.NoError(t, mw.Close())
	router := gin.New()
	router.POST("/artifact/delete", func(c *gin.Context) {
		c.Set("username", f.owner)
		c.Request = c.Request.WithContext(f.ctx)
	}, f.handler.DeleteSpecificArtifactOfApp)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/artifact/delete", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	router.ServeHTTP(w, req)
	return w
}

func storedArtifactLinks(t *testing.T, f handlerFixture, versionID primitive.ObjectID) []string {
	t.Helper()
	var stored struct {
		Artifacts []struct {
			Link string `bson:"link"`
		} `bson:"artifacts"`
	}
	require.NoError(t, f.db.Collection("apps").FindOne(context.Background(), bson.M{"_id": versionID}).Decode(&stored))
	links := make([]string, 0, len(stored.Artifacts))
	for _, a := range stored.Artifacts {
		links = append(links, a.Link)
	}
	return links
}

// insertArtifactVersion stores version 1.0.0 of a new public app with one artifact per link.
func insertArtifactVersion(t *testing.T, f handlerFixture, links ...string) (string, primitive.ObjectID) {
	t.Helper()
	channelID, err := f.repo.CreateChannel("stable", f.owner, f.ctx)
	require.NoError(t, err)
	appName := f.owner + "app"
	id := f.createApp(t, appName)
	artifacts := bson.A{}
	for _, link := range links {
		artifacts = append(artifacts, bson.M{"link": link, "package": ".bin"})
	}
	versionID := primitive.NewObjectID()
	_, err = f.db.Collection("apps").InsertOne(context.Background(), bson.M{
		"_id": versionID, "app_id": id, "owner": f.owner, "version": "1.0.0", "channel_id": channelID,
		"published": true, "updated_at": time.Now(), "artifacts": artifacts,
	})
	require.NoError(t, err)
	return appName, versionID
}

// A bad index used to be logged only, and the handler answered 200 with a false result; "-1" panicked.
// To verify: In mongod DeleteSpecificArtifactOfApp return the Atoi error for every bad index again; the out-of-range cases will fail (200 or 500).
func TestDeleteSpecificArtifact_BadIndex(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index string
		want  int
	}{
		{"index outside the artifact list", "5", http.StatusBadRequest},
		{"negative index", "-1", http.StatusBadRequest},
		{"index that overflows int", "99999999999999999999", http.StatusBadRequest},
		{"non-numeric index", "not-an-index", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandlerFixture(t, false)
			appName, versionID := insertArtifactVersion(t, f, "http://storage.invalid/app.bin")
			w := postArtifactDelete(t, f, map[string]any{
				"id": versionID.Hex(), "app_name": appName, "version": "1.0.0", "artifacts_to_delete": []string{tc.index},
			})
			require.Equal(t, tc.want, w.Code, w.Body.String())
			assert.Len(t, storedArtifactLinks(t, f, versionID), 1)
		})
	}
}

// Indices used to be applied one by one to the shrinking list: ["0","1"] on [a,b,c] removed a and c.
// To verify: In mongod DeleteSpecificArtifactOfApp remove each index from appData.Artifacts in the loop again; both cases will fail.
func TestDeleteSpecificArtifact_IndicesReferToStoredList(t *testing.T) {
	const a, b, c = "http://storage.invalid/a.bin", "http://storage.invalid/b.bin", "http://storage.invalid/c.bin"
	for _, tc := range []struct {
		name    string
		indices []string
		left    []string
	}{
		{"two adjacent indices", []string{"0", "1"}, []string{c}},
		{"unordered with a repeat", []string{"2", "0", "2"}, []string{b}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandlerFixture(t, false)
			appName, versionID := insertArtifactVersion(t, f, a, b, c)
			w := postArtifactDelete(t, f, map[string]any{
				"id": versionID.Hex(), "app_name": appName, "version": "1.0.0", "artifacts_to_delete": tc.indices,
			})
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, tc.left, storedArtifactLinks(t, f, versionID))
		})
	}
}

// A request that matched no version used to answer 200 with a true result, invalidating caches and
// emitting version.updated; an unknown app failed with 500 in CheckPrivate.
// To verify: In mongod DeleteSpecificArtifactOfApp return links, true, nil when no document matches; the cases will fail.
func TestDeleteSpecificArtifact_NoMatchingVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		data func(appName string, versionID primitive.ObjectID) map[string]any
	}{
		{"unknown version id", func(appName string, _ primitive.ObjectID) map[string]any {
			return map[string]any{"id": primitive.NewObjectID().Hex(), "app_name": appName, "version": "1.0.0", "artifacts_to_delete": []string{"0"}}
		}},
		{"version string of another version", func(appName string, versionID primitive.ObjectID) map[string]any {
			return map[string]any{"id": versionID.Hex(), "app_name": appName, "version": "9.9.9", "artifacts_to_delete": []string{"0"}}
		}},
		{"unknown app", func(_ string, versionID primitive.ObjectID) map[string]any {
			return map[string]any{"id": versionID.Hex(), "app_name": "missingapp", "version": "1.0.0", "artifacts_to_delete": []string{"0"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandlerFixture(t, false)
			appName, versionID := insertArtifactVersion(t, f, "http://storage.invalid/app.bin")
			w := postArtifactDelete(t, f, tc.data(appName, versionID))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.JSONEq(t, `{"deleteSpecificArtifactResult":false}`, w.Body.String())
			assert.Len(t, storedArtifactLinks(t, f, versionID), 1)
		})
	}
}

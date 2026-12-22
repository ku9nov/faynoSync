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

			var body bytes.Buffer
			mw := multipart.NewWriter(&body)
			data, err := json.Marshal(map[string]any{
				"id": versionID.Hex(), "app_name": appName, "version": "1.0.0", "channel": "stable", "artifacts_to_delete": []string{"1"},
			})
			require.NoError(t, err)
			require.NoError(t, mw.WriteField("data", string(data)))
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
			require.Equal(t, tc.wantCode, w.Code, w.Body.String())

			var stored struct {
				Artifacts []bson.M `bson:"artifacts"`
			}
			require.NoError(t, f.db.Collection("apps").FindOne(ctx, bson.M{"_id": versionID}).Decode(&stored))
			assert.Len(t, stored.Artifacts, tc.wantLeft)
		})
	}
}

// A bad index used to be logged only, and the handler answered 200 with a false result; "-1" panicked.
// To verify: In mongod DeleteSpecificArtifactOfApp return the Atoi error for every bad index again; the out-of-range cases will fail (200).
func TestDeleteSpecificArtifact_BadIndex(t *testing.T) {
	for _, tc := range []struct {
		name  string
		index string
		want  int
	}{
		{"index outside the artifact list", "5", http.StatusBadRequest},
		{"negative index", "-1", http.StatusBadRequest},
		{"non-numeric index", "not-an-index", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandlerFixture(t, false)
			ctx := context.Background()
			channelID, err := f.repo.CreateChannel("stable", f.owner, f.ctx)
			require.NoError(t, err)
			appName := f.owner + "app"
			id := f.createApp(t, appName)
			versionID := primitive.NewObjectID()
			_, err = f.db.Collection("apps").InsertOne(ctx, bson.M{
				"_id": versionID, "app_id": id, "owner": f.owner, "version": "1.0.0", "channel_id": channelID,
				"published": true, "updated_at": time.Now(),
				"artifacts": bson.A{bson.M{"link": "http://storage.invalid/app.bin", "package": ".bin"}},
			})
			require.NoError(t, err)

			var body bytes.Buffer
			mw := multipart.NewWriter(&body)
			data, err := json.Marshal(map[string]any{
				"id": versionID.Hex(), "app_name": appName, "version": "1.0.0", "artifacts_to_delete": []string{tc.index},
			})
			require.NoError(t, err)
			require.NoError(t, mw.WriteField("data", string(data)))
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
			require.Equal(t, tc.want, w.Code, w.Body.String())

			var stored struct {
				Artifacts []bson.M `bson:"artifacts"`
			}
			require.NoError(t, f.db.Collection("apps").FindOne(ctx, bson.M{"_id": versionID}).Decode(&stored))
			assert.Len(t, stored.Artifacts, 1)
		})
	}
}

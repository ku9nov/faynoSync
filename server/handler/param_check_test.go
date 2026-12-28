package handler

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"faynoSync/mongod"
	"faynoSync/server/handler/info"
	"faynoSync/server/utils"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// To verify: Answer 400 with err.Error() after the parameter check in any of the handlers; its case fails.
func TestParamCheck_DatabaseDown_Returns500(t *testing.T) {
	gin.SetMode(gin.TestMode)
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI("mongodb://127.0.0.1:1"))
	require.NoError(t, err)
	require.NoError(t, client.Disconnect(context.Background()))
	f := &cleanupFixture{handlerFixture: handlerFixture{
		handler: NewAppHandler(client, nil, client.Database("down"), nil, false),
		owner:   "admin",
		ctx:     utils.WithPrincipal(context.Background(), utils.Principal{Type: utils.PrincipalAdmin, Username: "admin"}),
	}}
	data := map[string]any{"id": "64f1c0a2b3c4d5e6f7a8b9c0", "app_name": "app", "version": "1.0.0", "channel": "stable", "platform": "linux", "arch": "x64"}
	files := []testFile{{name: "app.zip", content: "zip"}}

	for name, tt := range map[string]struct {
		method, target string
		handle         gin.HandlerFunc
	}{
		"check version":   {http.MethodGet, "/checkVersion?app_name=app&version=1.0.0&channel=stable&owner=admin", f.handler.FindLatestVersion},
		"upload":          {http.MethodPost, "/upload", f.handler.UploadApp},
		"update version":  {http.MethodPost, "/apps/update", f.handler.UpdateSpecificApp},
		"delete artifact": {http.MethodPost, "/artifact/delete", f.handler.DeleteSpecificArtifactOfApp},
	} {
		t.Run(name, func(t *testing.T) {
			w := f.serve(f.ctx, tt.method, tt.target, data, files, tt.handle)

			assert.Equal(t, http.StatusInternalServerError, w.Code)
			assert.JSONEq(t, `{"error":"failed to check parameters"}`, w.Body.String())
		})
	}
}

type brokenLatest struct {
	mongod.AppRepository
	err error
}

func (r brokenLatest) CheckLatestVersion(_, _, _, _, _ string, _ context.Context, _ string) (mongod.CheckResult, error) {
	return mongod.CheckResult{}, r.err
}

func TestCheckVersion_Errors(t *testing.T) {
	f := newCleanupFixture(t)
	f.upload(t, "1.0.0", "linux", "manual", testFile{name: "app.zip", content: "zip"})
	checkVersion := func(repo mongod.AppRepository, version string) (int, string) {
		target := "/checkVersion?app_name=" + f.app + "&version=" + version + "&channel=stable&platform=linux&arch=x64&owner=" + f.owner
		w := f.serve(f.ctx, http.MethodGet, target, nil, nil, func(c *gin.Context) { info.FindLatestVersion(c, repo, f.db, f.rdb, false) })
		return w.Code, w.Body.String()
	}

	// To verify: In FindLatestVersion answer 400 with err.Error(); test will fail (database host shown).
	t.Run("database error is hidden", func(t *testing.T) {
		code, body := checkVersion(brokenLatest{f.repo, errors.New("connection to mongo.internal:27017 refused")}, "1.0.0")
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.JSONEq(t, `{"error":"failed to check latest version"}`, body)
	})
	t.Run("message for the client stays 400", func(t *testing.T) {
		code, body := checkVersion(brokenLatest{f.repo, &mongod.ClientError{Message: "written for the client"}}, "1.0.0")
		assert.Equal(t, http.StatusBadRequest, code)
		assert.JSONEq(t, `{"error":"written for the client"}`, body)
	})
	// To verify: In CheckLatestVersion return the parse error of the requested version as is; test will fail (500).
	t.Run("malformed version stays 400", func(t *testing.T) {
		code, body := checkVersion(f.repo, "1..2")
		assert.Equal(t, http.StatusBadRequest, code)
		assert.JSONEq(t, `{"error":"malformed version: 1..2"}`, body)
	})
	t.Run("valid version still answers", func(t *testing.T) {
		code, body := checkVersion(f.repo, "0.9.0")
		assert.Equal(t, http.StatusOK, code)
		assert.Contains(t, body, `"update_available":true`)
	})
	// To verify: In getMeta return clientErrorf for every error; test will fail (400).
	t.Run("database error in the metadata lookup is hidden", func(t *testing.T) {
		canceled, cancel := context.WithCancel(f.ctx)
		cancel()
		_, err := f.repo.CheckLatestVersion(f.app, "0.9.0", "stable", "linux", "x64", canceled, f.owner)
		assert.ErrorIs(t, err, context.Canceled)
		code, body := checkVersion(brokenLatest{f.repo, err}, "0.9.0")
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.JSONEq(t, `{"error":"failed to check latest version"}`, body)
	})
	// To verify: In getMeta drop the ErrNoDocuments branch; test will fail (500).
	t.Run("missing channel stays 400", func(t *testing.T) {
		_, err := f.repo.CheckLatestVersion(f.app, "0.9.0", "nosuch", "linux", "x64", f.ctx, f.owner)
		code, body := checkVersion(brokenLatest{f.repo, err}, "0.9.0")
		assert.Equal(t, http.StatusBadRequest, code)
		assert.JSONEq(t, `{"error":"channel_name not found in apps_meta collection"}`, body)
	})
	// To verify: In CheckLatestVersion build the "no matching documents" error with fmt.Errorf; test will fail (500).
	t.Run("no published version stays 400", func(t *testing.T) {
		_, err := f.db.Collection("apps").UpdateMany(f.ctx, bson.M{"owner": f.owner}, bson.M{"$set": bson.M{"published": false}})
		require.NoError(t, err)
		code, body := checkVersion(f.repo, "0.9.0")
		assert.Equal(t, http.StatusBadRequest, code)
		assert.JSONEq(t, `{"error":"no matching documents found for app_name: `+f.app+`"}`, body)
	})
}

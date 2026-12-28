package handler

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"faynoSync/mongod"
	"faynoSync/server/handler/create"
	"faynoSync/server/handler/update"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// failingRepository records the first file of a request and fails on the second.
type failingRepository struct {
	mongod.AppRepository
	calls *int
}

func (r failingRepository) fail() error {
	if *r.calls++; *r.calls == 2 {
		return errors.New("write failed")
	}
	return nil
}

func (r failingRepository) Upload(q map[string]interface{}, link, ext, owner string, ctx context.Context, rdb *redis.Client, env *viper.Viper, private bool) (interface{}, error) {
	if err := r.fail(); err != nil {
		return nil, err
	}
	return r.AppRepository.Upload(q, link, ext, owner, ctx, rdb, env, private)
}

func (r failingRepository) UpdateSpecificApp(id primitive.ObjectID, owner string, q map[string]interface{}, link, ext string, ctx context.Context) (mongod.VersionUpdate, error) {
	if err := r.fail(); err != nil {
		return mongod.VersionUpdate{}, err
	}
	return r.AppRepository.UpdateSpecificApp(id, owner, q, link, ext, ctx)
}

func isObjectWrite(method, path string) bool {
	return method == http.MethodPut && !strings.Contains(path, "/pending/")
}

// presigned runs the whole presigned flow: the feed goes inline, the rest straight to storage.
func (f *cleanupFixture) presigned(t *testing.T, version string, files []testFile, ctx context.Context, repo mongod.AppRepository, beforeComplete func()) *httptest.ResponseRecorder {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"app_name": f.app, "version": version, "channel": "stable", "publish": true, "platform": "windows", "arch": "x64", "updater": "velopack",
	})
	require.NoError(t, err)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	require.NoError(t, mw.WriteField("data", string(data)))
	var manifest []map[string]any
	contents := map[string]string{}
	for _, file := range files {
		if strings.HasSuffix(file.name, ".json") {
			part, err := mw.CreateFormFile("file", file.name)
			require.NoError(t, err)
			_, _ = part.Write([]byte(file.content))
			continue
		}
		contents[file.name] = file.content
		manifest = append(manifest, map[string]any{"name": file.name, "md5": fmt.Sprintf("%x", md5.Sum([]byte(file.content))), "length": len(file.content)})
	}
	rawManifest, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NoError(t, mw.WriteField("files", string(rawManifest)))
	require.NoError(t, mw.Close())

	send := func(ctx context.Context, contentType string, body *bytes.Buffer, handle gin.HandlerFunc) *httptest.ResponseRecorder {
		router := gin.New()
		router.POST("/", func(c *gin.Context) {
			c.Set("username", f.owner)
			c.Request = c.Request.WithContext(ctx)
		}, handle)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", body)
		req.Header.Set("Content-Type", contentType)
		router.ServeHTTP(w, req)
		return w
	}
	t.Cleanup(func() {
		_, _ = f.db.Collection("pending_uploads").DeleteMany(context.Background(), bson.M{"owner": f.owner})
	})
	w := send(f.ctx, mw.FormDataContentType(), &body, func(c *gin.Context) { create.InitPresignedUpload(c, f.db) })
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var started struct {
		UploadID string `json:"upload_id"`
		Files    []struct {
			Name    string            `json:"name"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		} `json:"files"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &started))
	for _, file := range started.Files {
		req, err := http.NewRequest(http.MethodPut, file.URL, strings.NewReader(contents[file.Name]))
		require.NoError(t, err)
		for name, value := range file.Headers {
			req.Header.Set(name, value)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}
	if beforeComplete != nil {
		beforeComplete()
	}
	return send(ctx, "application/json", bytes.NewBufferString(fmt.Sprintf(`{"upload_id":%q}`, started.UploadID)), func(c *gin.Context) {
		create.CompletePresignedUpload(c, repo, f.db, f.rdb, true)
	})
}

// The uploaded feed takes the place of the managed one before the version is recorded. When a later file failed,
// the raw feed stayed there and hid every other version from the clients.
// To verify: Drop the finalize call of the failing branch in the handler; its case fails (1.0.0 not listed). Pass
// the file names in finalizeFailed, or copy the installers in UpdateSpecificApp's failed finalize; Setup.exe fails.
func TestPartialUpload_FeedIsRewritten(t *testing.T) {
	// The package comes last, so the feed and the installer are stored when it fails.
	packageLast := func(version string) []testFile {
		files := velopackFiles(version)
		return []testFile{files[1], {"MyApp-Setup.exe", "setup " + version}, files[0]}
	}
	refusePackage := func(f *cleanupFixture) {
		f.storage.refuseWhen(func(method, path string) bool {
			return isObjectWrite(method, path) && strings.HasSuffix(path, ".nupkg")
		})
	}
	upload := func(f *cleanupFixture, repo mongod.AppRepository) *httptest.ResponseRecorder {
		data := map[string]any{"app_name": f.app, "version": "1.0.1", "channel": "stable", "publish": true, "platform": "windows", "arch": "x64", "updater": "velopack"}
		return f.serve(f.ctx, http.MethodPost, "/upload", data, packageLast("1.0.1"), func(c *gin.Context) {
			create.UploadApp(c, repo, f.db, f.rdb, true)
		})
	}
	addToVersion := func(t *testing.T, f *cleanupFixture, repo mongod.AppRepository, prepare func()) *httptest.ResponseRecorder {
		id := f.upload(t, "1.0.1", "linux", "velopack", velopackFiles("1.0.1")...)
		prepare()
		data := map[string]any{"id": id.Hex(), "app_name": f.app, "version": "1.0.1", "platform": "windows", "arch": "x64", "updater": "velopack"}
		return f.serve(f.ctx, http.MethodPost, "/apps/update", data, packageLast("1.0.1"), func(c *gin.Context) {
			update.UpdateSpecificApp(c, repo, f.db, f.rdb, true)
		})
	}
	for name, run := range map[string]func(*testing.T, *cleanupFixture) *httptest.ResponseRecorder{
		"upload, storage error": func(t *testing.T, f *cleanupFixture) *httptest.ResponseRecorder {
			refusePackage(f)
			return upload(f, f.repo)
		},
		"upload, database error": func(t *testing.T, f *cleanupFixture) *httptest.ResponseRecorder {
			return upload(f, failingRepository{f.repo, new(int)})
		},
		"update, storage error": func(t *testing.T, f *cleanupFixture) *httptest.ResponseRecorder {
			return addToVersion(t, f, f.repo, func() { refusePackage(f) })
		},
		"update, database error": func(t *testing.T, f *cleanupFixture) *httptest.ResponseRecorder {
			return addToVersion(t, f, failingRepository{f.repo, new(int)}, func() {})
		},
		"presigned, storage error": func(t *testing.T, f *cleanupFixture) *httptest.ResponseRecorder {
			return f.presigned(t, "1.0.1", packageLast("1.0.1"), f.ctx, f.repo, func() { refusePackage(f) })
		},
		"presigned, database error": func(t *testing.T, f *cleanupFixture) *httptest.ResponseRecorder {
			return f.presigned(t, "1.0.1", packageLast("1.0.1"), f.ctx, failingRepository{f.repo, new(int)}, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCleanupFixture(t)
			f.upload(t, "1.0.0", "windows", "velopack", packageLast("1.0.0")...)
			cached := f.cacheResponse(t, "stable")

			w := run(t, f)
			require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
			var response map[string]string
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response), "one JSON body: %s", w.Body.String())
			assert.NotContains(t, w.Body.String(), "write failed", "the database error belongs in the log")

			feed := f.object(t, f.velopackKey("windows", "releases.stable.json"))
			assert.Contains(t, feed, nupkgName("1.0.0"))
			assert.NotContains(t, feed, nupkgName("1.0.1"), "the package was not stored or not recorded")
			f.assertCached(t, cached, 0)
			assert.Equal(t, "setup 1.0.0", f.object(t, f.velopackKey("windows", "MyApp-Setup.exe")))
		})
	}
}

// To verify: In CompletePresignedUpload clean up with ctx instead of the detached context; test fails (staged objects left).
func TestClientDisconnect_DoesNotStopThePresignedCleanup(t *testing.T) {
	f := newCleanupFixture(t)
	ctx, hangUp := context.WithCancel(f.ctx)
	defer hangUp()
	stored := 0
	repo := hookRepository{f.repo, func() {
		if stored++; stored == 2 {
			hangUp()
		}
	}}
	w := f.presigned(t, "1.0.0", velopackFiles("1.0.0"), ctx, repo, func() {
		require.Len(t, f.storage.paths("/pending/"), 2, "precondition: both files are staged")
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Empty(t, f.storage.paths("/pending/"))
	left, err := f.db.Collection("pending_uploads").CountDocuments(context.Background(), bson.M{"owner": f.owner})
	require.NoError(t, err)
	assert.Zero(t, left)
}

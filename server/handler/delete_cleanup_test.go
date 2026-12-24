package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"faynoSync/mongod"
	"faynoSync/server/handler/create"
	deletehandler "faynoSync/server/handler/delete"
	"faynoSync/server/handler/info"
	"faynoSync/server/handler/update"
	"faynoSync/server/model"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// hookRepository runs a hook right after a change is committed.
type hookRepository struct {
	mongod.AppRepository
	committed func()
}

func (r hookRepository) DeleteSpecificArtifactOfApp(id primitive.ObjectID, q map[string]interface{}, ctx context.Context, owner string) ([]string, bool, error) {
	defer r.committed()
	return r.AppRepository.DeleteSpecificArtifactOfApp(id, q, ctx, owner)
}

func (r hookRepository) DeleteVersionsByIDs(ids []primitive.ObjectID, owner string, ctx context.Context) (int64, error) {
	defer r.committed()
	return r.AppRepository.DeleteVersionsByIDs(ids, owner, ctx)
}

func (r hookRepository) UpdateSpecificApp(id primitive.ObjectID, owner string, q map[string]interface{}, link, ext string, ctx context.Context) (mongod.VersionUpdate, error) {
	defer r.committed()
	return r.AppRepository.UpdateSpecificApp(id, owner, q, link, ext, ctx)
}

func (r hookRepository) Upload(q map[string]interface{}, link, ext, owner string, ctx context.Context, rdb *redis.Client, env *viper.Viper, private bool) (interface{}, error) {
	defer r.committed()
	return r.AppRepository.Upload(q, link, ext, owner, ctx, rdb, env, private)
}

type testFile struct{ name, content string }

type cleanupFixture struct {
	handlerFixture
	storage *fakeStorage
	repo    mongod.AppRepository
	app     string
	bucket  string
}

func newCleanupFixture(t *testing.T) *cleanupFixture {
	t.Helper()
	f := &cleanupFixture{handlerFixture: newHandlerFixture(t, true), storage: useFakeStorage(t), bucket: "public/"}
	f.repo = f.handlerFixture.repo
	f.app = f.owner + "app"
	_, err := f.repo.CreateApp(f.app, "", "", false, "", false, false, false, f.owner, f.ctx)
	require.NoError(t, err)
	_, err = f.repo.CreateChannel("stable", f.owner, f.ctx)
	require.NoError(t, err)
	for _, platform := range []string{"windows", "linux"} {
		_, err = f.repo.CreatePlatform(platform, []model.Updater{{Type: "manual", Default: true}}, f.owner, f.ctx)
		require.NoError(t, err)
	}
	_, err = f.repo.CreateArch("x64", f.owner, f.ctx)
	require.NoError(t, err)
	return f
}

func (f *cleanupFixture) serve(ctx context.Context, method, target string, data map[string]any, files []testFile, handle gin.HandlerFunc) *httptest.ResponseRecorder {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if data != nil {
		raw, _ := json.Marshal(data)
		_ = mw.WriteField("data", string(raw))
	}
	for _, file := range files {
		part, _ := mw.CreateFormFile("file", file.name)
		_, _ = part.Write([]byte(file.content))
	}
	_ = mw.Close()
	router := gin.New()
	router.Handle(method, "/*any", func(c *gin.Context) {
		c.Set("username", f.owner)
		c.Request = c.Request.WithContext(ctx)
	}, handle)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	router.ServeHTTP(w, req)
	return w
}

func (f *cleanupFixture) upload(t *testing.T, version, platform, updater string, files ...testFile) primitive.ObjectID {
	t.Helper()
	w := f.serve(f.ctx, http.MethodPost, "/upload", map[string]any{
		"app_name": f.app, "version": version, "channel": "stable", "publish": true, "platform": platform, "arch": "x64", "updater": updater,
	}, files, f.handler.UploadApp)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var response map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	id, err := primitive.ObjectIDFromHex(response["uploadResult.Uploaded"])
	require.NoError(t, err)
	return id
}

func (f *cleanupFixture) deleteArtifact(ctx context.Context, id primitive.ObjectID, version string, extra map[string]any) *httptest.ResponseRecorder {
	data := map[string]any{"id": id.Hex(), "app_name": f.app, "version": version}
	for k, v := range extra {
		data[k] = v
	}
	return f.serve(ctx, http.MethodPost, "/artifact/delete", data, nil, func(c *gin.Context) {
		deletehandler.DeleteSpecificArtifactOfApp(c, f.repo, f.db, f.rdb, true)
	})
}

func (f *cleanupFixture) deleteVersion(ctx context.Context, ids ...primitive.ObjectID) *httptest.ResponseRecorder {
	query := url.Values{}
	for _, id := range ids {
		query.Add("id", id.Hex())
	}
	return f.serve(ctx, http.MethodDelete, "/apps/delete?"+query.Encode(), nil, nil, func(c *gin.Context) {
		deletehandler.DeleteSpecificVersionOfApp(c, f.repo, f.db, f.rdb, true)
	})
}

// index finds the stored artifact whose link contains part.
func (f *cleanupFixture) index(t *testing.T, id primitive.ObjectID, part string) []string {
	t.Helper()
	for i, link := range storedArtifactLinks(t, f.handlerFixture, id) {
		if strings.Contains(link, part) {
			return []string{fmt.Sprint(i)}
		}
	}
	t.Fatalf("no artifact link contains %q", part)
	return nil
}

func (f *cleanupFixture) object(t *testing.T, key string) string {
	t.Helper()
	content, ok := f.storage.get(f.bucket + key)
	require.True(t, ok, "%s%s must exist", f.bucket, key)
	return content
}

func (f *cleanupFixture) cacheResponse(t *testing.T, channel string) string {
	t.Helper()
	key := info.CreateCacheKey(map[string]interface{}{
		"owner": f.owner, "app_name": f.app, "version": "0.9.0", "channel": channel, "platform": "windows", "arch": "x64",
	})
	require.NoError(t, f.rdb.Set(context.Background(), key, `{"update_available":true}`, time.Hour).Err())
	return key
}

func (f *cleanupFixture) assertCached(t *testing.T, key string, want int64) {
	t.Helper()
	got, err := f.rdb.Exists(context.Background(), key).Result()
	require.NoError(t, err)
	assert.Equal(t, want, got, "cached response %s", key)
}

func nupkgName(version string) string { return "MyApp-" + version + "-full.nupkg" }

func velopackFiles(version string) []testFile {
	return []testFile{
		{nupkgName(version), "nupkg " + version},
		{"releases.stable.json", fmt.Sprintf(`{"Assets":[{"Type":"Full","FileName":"%s","SHA1":"a","SHA256":"b","Size":100}]}`, nupkgName(version))},
	}
}

func (f *cleanupFixture) velopackKey(platform, file string) string {
	return fmt.Sprintf("velopack/%s/%s/%s/x64/%s", f.owner, f.app, platform, file)
}

// A client that hung up canceled the request context, and with it the cache invalidation and the feed rewrite.
// To verify: Pass c.Request.Context() instead of the detached one to the work after the commit in any of the
// three handlers; its case fails (cached response kept, feed not rewritten).
func TestClientDisconnect_DoesNotStopTheCleanup(t *testing.T) {
	for name, change := range map[string]func(*cleanupFixture, *testing.T, context.Context, primitive.ObjectID) *httptest.ResponseRecorder{
		"artifact delete": func(f *cleanupFixture, t *testing.T, ctx context.Context, id primitive.ObjectID) *httptest.ResponseRecorder {
			return f.deleteArtifact(ctx, id, "1.0.1", map[string]any{"artifacts_to_delete": f.index(t, id, nupkgName("1.0.1"))})
		},
		"version delete": func(f *cleanupFixture, _ *testing.T, ctx context.Context, id primitive.ObjectID) *httptest.ResponseRecorder {
			return f.deleteVersion(ctx, id)
		},
		"unpublish": func(f *cleanupFixture, _ *testing.T, ctx context.Context, id primitive.ObjectID) *httptest.ResponseRecorder {
			data := map[string]any{"id": id.Hex(), "app_name": f.app, "version": "1.0.1", "channel": "stable", "publish": false}
			return f.serve(ctx, http.MethodPost, "/apps/update", data, nil, func(c *gin.Context) {
				update.UpdateSpecificApp(c, f.repo, f.db, f.rdb, true)
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCleanupFixture(t)
			f.upload(t, "1.0.0", "windows", "velopack", velopackFiles("1.0.0")...)
			id := f.upload(t, "1.0.1", "windows", "velopack", velopackFiles("1.0.1")...)
			cached := f.cacheResponse(t, "stable")

			ctx, hangUp := context.WithCancel(f.ctx)
			defer hangUp()
			f.repo = hookRepository{f.repo, hangUp}
			w := change(f, t, ctx, id)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			f.assertCached(t, cached, 0)
			feed := f.object(t, f.velopackKey("windows", "releases.stable.json"))
			assert.Contains(t, feed, nupkgName("1.0.0"))
			assert.NotContains(t, feed, nupkgName("1.0.1"))
		})
	}
}

func sparkleFiles(version string) []testFile {
	archive := "MyApp-" + version + ".zip"
	return []testFile{
		{archive, "zip " + version},
		{"appcast.xml", fmt.Sprintf(`<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel><item><title>%s</title><sparkle:version>%s</sparkle:version><enclosure url="https://example.com/%s" sparkle:edSignature="sig" length="9" type="application/octet-stream"/></item></channel></rss>`, version, version, archive)},
	}
}

// A generated feed that the version does not list as its own artifact is not deleted with the version's files,
// and once the last version is gone app-wide discovery no longer visits it.
// To verify: In DeleteSpecificVersionOfApp call Materialize*ForApp instead of Materialize*ForTuplesOrFull; every
// case fails (the feed still offers the deleted version).
func TestDeleteVersion_LastOneEmptiesItsFeed(t *testing.T) {
	deleteFeedArtifact := func(t *testing.T, f *cleanupFixture, id primitive.ObjectID, version, feed string) {
		w := f.deleteArtifact(f.ctx, id, version, map[string]any{"artifacts_to_delete": f.index(t, id, feed)})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	}
	for name, tc := range map[string]struct {
		upload func(*testing.T, *cleanupFixture) []primitive.ObjectID
		feeds  func(*cleanupFixture) []string
	}{
		"velopack feed uploaded under the vpk default name": {
			upload: func(t *testing.T, f *cleanupFixture) []primitive.ObjectID {
				files := velopackFiles("1.0.0")
				files[1].name = "releases.win.json"
				return []primitive.ObjectID{f.upload(t, "1.0.0", "windows", "velopack", files...)}
			},
			feeds: func(f *cleanupFixture) []string { return []string{f.velopackKey("windows", "releases.stable.json")} },
		},
		"feed artifacts deleted before their versions": {
			upload: func(t *testing.T, f *cleanupFixture) []primitive.ObjectID {
				velopackID := f.upload(t, "1.0.0", "windows", "velopack", velopackFiles("1.0.0")...)
				deleteFeedArtifact(t, f, velopackID, "1.0.0", "releases.stable.json")
				sparkleID := f.upload(t, "2.0.0", "linux", "sparkle", sparkleFiles("2.0.0")...)
				deleteFeedArtifact(t, f, sparkleID, "2.0.0", "appcast.stable.xml")
				return []primitive.ObjectID{velopackID, sparkleID}
			},
			feeds: func(f *cleanupFixture) []string {
				return []string{
					f.velopackKey("windows", "releases.stable.json"),
					fmt.Sprintf("sparkle/%s/%s/linux/x64/appcast.stable.xml", f.owner, f.app),
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCleanupFixture(t)
			ids := tc.upload(t, f)
			for _, feed := range tc.feeds(f) {
				require.Contains(t, f.object(t, feed), "MyApp-", "%s before the delete", feed)
			}
			w := f.deleteVersion(f.ctx, ids...)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			for _, feed := range tc.feeds(f) {
				assert.NotContains(t, f.object(t, feed), "MyApp-", "%s after the delete", feed)
			}
		})
	}
}

// A version can still list a platform's feed file after its last package there is gone.
// To verify: In VelopackVersionTuples and SparkleVersionTuples drop the feed-file condition; both cases fail
// (the linux feed is deleted with the version and not written back).
func TestDeleteVersion_KeepsFeedOfPlatformWithoutPackages(t *testing.T) {
	for updater, tc := range map[string]struct {
		files func(string) []testFile
		feed  string
	}{
		"velopack": {velopackFiles, "releases.stable.json"},
		"sparkle":  {sparkleFiles, "appcast.stable.xml"},
	} {
		t.Run(updater, func(t *testing.T) {
			f := newCleanupFixture(t)
			f.upload(t, "1.0.0", "linux", updater, tc.files("1.0.0")...)
			id := f.upload(t, "1.0.1", "linux", updater, tc.files("1.0.1")...)
			f.upload(t, "1.0.1", "windows", updater, tc.files("1.0.1")...)
			w := f.deleteArtifact(f.ctx, id, "1.0.1", map[string]any{"artifacts_to_delete": f.index(t, id, "linux/x64/MyApp-1.0.1")})
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			w = f.deleteVersion(f.ctx, id)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			feed := f.object(t, fmt.Sprintf("%s/%s/%s/linux/x64/%s", updater, f.owner, f.app, tc.feed))
			assert.Contains(t, feed, "MyApp-1.0.0")
			assert.NotContains(t, feed, "MyApp-1.0.1")
		})
	}
}

// To verify: In FinalizeUpload use the caller's context; test fails (cached response kept, raw feed left in place).
func TestClientDisconnect_DoesNotStopFinalizeUpload(t *testing.T) {
	f := newCleanupFixture(t)
	f.upload(t, "1.0.0", "windows", "velopack", velopackFiles("1.0.0")...)
	cached := f.cacheResponse(t, "stable")

	ctx, hangUp := context.WithCancel(f.ctx)
	defer hangUp()
	stored := 0
	repo := hookRepository{f.repo, func() {
		if stored++; stored == 2 {
			hangUp()
		}
	}}
	data := map[string]any{"app_name": f.app, "version": "1.0.1", "channel": "stable", "publish": true, "platform": "windows", "arch": "x64", "updater": "velopack"}
	w := f.serve(ctx, http.MethodPost, "/upload", data, velopackFiles("1.0.1"), func(c *gin.Context) {
		create.UploadApp(c, repo, f.db, f.rdb, true)
	})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	f.assertCached(t, cached, 0)
	feed := f.object(t, f.velopackKey("windows", "releases.stable.json"))
	assert.Contains(t, feed, nupkgName("1.0.0"))
	assert.Contains(t, feed, nupkgName("1.0.1"))
}

// Without the record, /tuf/v1/artifacts/delete can no longer find the target to take out of the metadata.
// To verify: In mongod DeleteSpecificArtifactOfApp drop the ErrSignedArtifactDelete check; test fails (200).
func TestDeleteArtifact_SignedArtifactRefused(t *testing.T) {
	f := newCleanupFixture(t)
	id := f.upload(t, "1.0.0", "windows", "manual", testFile{"MyApp.exe", "exe"})
	_, err := f.db.Collection("apps").UpdateOne(context.Background(), bson.M{"_id": id}, bson.M{"$set": bson.M{"artifacts.0.tuf_signed": true}})
	require.NoError(t, err)
	w := f.deleteArtifact(f.ctx, id, "1.0.0", map[string]any{"artifacts_to_delete": []string{"0"}})
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "unsign")
	assert.Len(t, storedArtifactLinks(t, f.handlerFixture, id), 1)
	assert.Empty(t, f.storage.deletedPaths())
}

// To verify: In DeleteSpecificVersionOfApp drop the respondOnSignedVersions call; both cases fail (200).
func TestDeleteVersion_SignedArtifactRefused(t *testing.T) {
	f := newCleanupFixture(t)
	unsigned := f.upload(t, "1.0.0", "windows", "manual", testFile{"MyApp.exe", "exe"})
	signed := f.upload(t, "1.0.1", "windows", "manual", testFile{"MyApp.exe", "exe"})
	f.upload(t, "1.0.1", "linux", "manual", testFile{"MyApp.deb", "deb"})
	_, err := f.db.Collection("apps").UpdateOne(context.Background(), bson.M{"_id": signed}, bson.M{"$set": bson.M{"artifacts.1.tuf_signed": true}})
	require.NoError(t, err)
	for name, ids := range map[string][]primitive.ObjectID{"one version": {signed}, "together with an unsigned one": {unsigned, signed}} {
		t.Run(name, func(t *testing.T) {
			w := f.deleteVersion(f.ctx, ids...)
			require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
			assert.JSONEq(t, `{"error":"the artifact is signed with TUF; unsign it before deleting it","details":"signed versions: 1.0.1"}`, w.Body.String())
			assert.Len(t, storedArtifactLinks(t, f.handlerFixture, unsigned), 1)
			assert.Len(t, storedArtifactLinks(t, f.handlerFixture, signed), 2)
			assert.Empty(t, f.storage.deletedPaths())
		})
	}
}

// The body used to be two JSON objects in a row.
// To verify: In utils.extractParamsFromPost write the 400 with c.JSON too; both handlers fail to decode.
func TestMissingData_AnswersOneError(t *testing.T) {
	f := newCleanupFixture(t)
	for name, handle := range map[string]gin.HandlerFunc{"upload": f.handler.UploadApp, "artifact delete": f.handler.DeleteSpecificArtifactOfApp} {
		t.Run(name, func(t *testing.T) {
			w := f.serve(f.ctx, http.MethodPost, "/", nil, nil, handle)
			require.Equal(t, http.StatusBadRequest, w.Code)
			assert.JSONEq(t, `{"error":"no JSON data provided"}`, w.Body.String())
		})
	}
}

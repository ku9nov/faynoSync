package download

import (
	"context"
	"encoding/json"
	"errors"
	db "faynoSync/mongod"
	"faynoSync/server/model"
	"faynoSync/server/utils"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/spf13/viper"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// Embedding the interface makes any repository call the test did not stub panic.
type fakeRepository struct {
	db.AppRepository
	artifacts   map[string]*model.PrivateArtifact
	sessions    map[string]string
	downloaders map[string]bool
	tokens      map[string]primitive.ObjectID
}

func (f *fakeRepository) SessionUsername(_ context.Context, token string) (string, error) {
	if username, ok := f.sessions[token]; ok {
		return username, nil
	}
	return "", errors.New("session rejected")
}

func (f *fakeRepository) FindPrivateArtifact(_ context.Context, key string) (*model.PrivateArtifact, error) {
	if artifact, ok := f.artifacts[key]; ok {
		return artifact, nil
	}
	return nil, db.ErrPrivateArtifactNotFound
}

func (f *fakeRepository) CanDownloadPrivateArtifact(_ context.Context, username string, _ *model.PrivateArtifact) (bool, error) {
	return f.downloaders[username], nil
}

func (f *fakeRepository) HasDownloadToken(_ context.Context, token string, artifact *model.PrivateArtifact) (bool, error) {
	channelID, ok := f.tokens[token]
	return ok && channelID == artifact.ChannelID, nil
}

func newTestContext(headers map[string]string) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/download?key=k", nil)
	for name, value := range headers {
		c.Request.Header.Set(name, value)
	}
	return c, recorder
}

func TestAuthorizeDownload(t *testing.T) {
	viper.Set("JWT_SECRET", "test-secret")
	adminJWT, err := utils.GenerateSessionJWT(primitive.NewObjectID(), utils.PrincipalAdmin, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	strangerJWT, err := utils.GenerateSessionJWT(primitive.NewObjectID(), utils.PrincipalAdmin, 0, "stranger")
	if err != nil {
		t.Fatal(err)
	}

	stable := primitive.NewObjectID()
	beta := primitive.NewObjectID()
	repo := &fakeRepository{
		sessions:    map[string]string{adminJWT: "admin", strangerJWT: "stranger"},
		downloaders: map[string]bool{"admin": true},
		tokens:      map[string]primitive.ObjectID{"fnd_stable": stable, "fnd_beta": beta},
	}
	strict := &model.PrivateArtifact{ChannelID: stable, DownloadMode: utils.DownloadModeStrict}
	unlisted := &model.PrivateArtifact{ChannelID: stable, DownloadMode: utils.DownloadModeUnlisted}
	unset := &model.PrivateArtifact{ChannelID: stable}

	cases := map[string]struct {
		artifact    *model.PrivateArtifact
		headers     map[string]string
		wantJSON    bool
		wantAllowed bool
	}{
		"strict anonymous":                 {strict, nil, false, false},
		"strict token of own channel":      {strict, map[string]string{utils.DownloadTokenHeader: "fnd_stable"}, false, true},
		"strict token of other channel":    {strict, map[string]string{utils.DownloadTokenHeader: "fnd_beta"}, false, false},
		"strict unknown token":             {strict, map[string]string{utils.DownloadTokenHeader: "fnd_nope"}, false, false},
		"strict api token as bearer":       {strict, map[string]string{"Authorization": "Bearer fns_abc"}, false, false},
		"strict jwt with access":           {strict, map[string]string{"Authorization": "Bearer " + adminJWT}, true, true},
		"strict jwt without access":        {strict, map[string]string{"Authorization": "Bearer " + strangerJWT}, false, false},
		"strict download token as bearer":  {strict, map[string]string{"Authorization": "Bearer fnd_stable"}, false, false},
		"unlisted anonymous":               {unlisted, nil, false, true},
		"unlisted jwt with access":         {unlisted, map[string]string{"Authorization": "Bearer " + adminJWT}, true, true},
		"unlisted jwt without access":      {unlisted, map[string]string{"Authorization": "Bearer " + strangerJWT}, false, true},
		"missing mode fails closed":        {unset, nil, false, false},
		"missing mode still accepts token": {unset, map[string]string{utils.DownloadTokenHeader: "fnd_stable"}, false, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c, _ := newTestContext(tc.headers)
			gotJSON, gotAllowed, err := authorizeDownload(context.Background(), c, repo, tc.artifact)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotJSON != tc.wantJSON || gotAllowed != tc.wantAllowed {
				t.Fatalf("got json=%v allowed=%v, want json=%v allowed=%v", gotJSON, gotAllowed, tc.wantJSON, tc.wantAllowed)
			}
		})
	}
}

func TestDeniedDownloadMatchesUnknownKey(t *testing.T) {
	repo := &fakeRepository{
		artifacts: map[string]*model.PrivateArtifact{
			"k": {ChannelID: primitive.NewObjectID(), DownloadMode: utils.DownloadModeStrict},
		},
	}

	denied, deniedRecorder := newTestContext(map[string]string{utils.DownloadTokenHeader: "fnd_wrong"})
	DownloadArtifact(denied, repo)

	unknown, unknownRecorder := newTestContext(nil)
	unknown.Request = httptest.NewRequest(http.MethodGet, "/download?key=missing", nil)
	DownloadArtifact(unknown, repo)

	if deniedRecorder.Code != http.StatusNotFound || unknownRecorder.Code != http.StatusNotFound {
		t.Fatalf("got denied=%d unknown=%d, want both 404", deniedRecorder.Code, unknownRecorder.Code)
	}
	if deniedRecorder.Body.String() != unknownRecorder.Body.String() {
		t.Fatalf("bodies differ: denied=%q unknown=%q", deniedRecorder.Body.String(), unknownRecorder.Body.String())
	}
}

type keyRecordingRepository struct {
	*fakeRepository
	keys []string
}

func (r *keyRecordingRepository) FindPrivateArtifact(ctx context.Context, key string) (*model.PrivateArtifact, error) {
	r.keys = append(r.keys, key)
	return r.fakeRepository.FindPrivateArtifact(ctx, key)
}

func TestDownloadRoutesResolveKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := &keyRecordingRepository{fakeRepository: &fakeRepository{}}
	router := gin.New()
	router.GET("/download", func(c *gin.Context) { DownloadArtifact(c, repo) })
	router.GET("/download/*key", func(c *gin.Context) { DownloadArtifact(c, repo) })

	cases := map[string]string{
		"/download?key=electron-builder%2Fapp-admin%2F1.0.0%2Flatest.yml":                "electron-builder/app-admin/1.0.0/latest.yml",
		"/download/electron-builder/app-admin/1.0.0/latest.yml?noCache=1":                "electron-builder/app-admin/1.0.0/latest.yml",
		"/download/electron-builder/app-admin/1.0.0/latest.yml?key=other":                "electron-builder/app-admin/1.0.0/latest.yml",
		"/download/sparkle/admin/My%20App/darwin/arm64/appcast.nightly.xml":              "sparkle/admin/My App/darwin/arm64/appcast.nightly.xml",
		"/download/velopack/admin/App/darwin/arm64/releases.nightly.json?localVersion=1": "velopack/admin/App/darwin/arm64/releases.nightly.json",
	}
	for target, want := range cases {
		t.Run(target, func(t *testing.T) {
			repo.keys = nil
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
			if recorder.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404 for an unknown key", recorder.Code)
			}
			if len(repo.keys) != 1 || repo.keys[0] != want {
				t.Fatalf("looked up %q, want %q", repo.keys, want)
			}
		})
	}
}

// The body used to be two JSON objects in a row.
// To verify: In utils.GeneratePresignedURL write the error with c.JSON too; test fails to decode the body.
func TestDownloadAnswersOneErrorWithoutAStorageClient(t *testing.T) {
	driver := viper.Get("STORAGE_DRIVER")
	viper.Set("STORAGE_DRIVER", "unknown")
	t.Cleanup(func() { viper.Set("STORAGE_DRIVER", driver) })
	repo := &fakeRepository{artifacts: map[string]*model.PrivateArtifact{"k": {DownloadMode: utils.DownloadModeUnlisted}}}
	c, recorder := newTestContext(nil)
	DownloadArtifact(c, repo)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", recorder.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", recorder.Body.String(), err)
	}
	if body["error"] != "Failed to generate pre-signed URL" {
		t.Errorf("error = %q", body["error"])
	}
}

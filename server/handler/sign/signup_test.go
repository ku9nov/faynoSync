package sign

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"faynoSync/mongod"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// A new admin named like an existing team user would make ResolveRequestOwner
// map that admin to the team user's tenant.
// To verify: In SignUp check the username only against admins; test will fail (admin created).
func TestSignUp_UsernameOfTeamUser_Rejected(t *testing.T) {
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	client, configDB := mongod.ConnectToDatabase(mongoURL)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	db := client.Database(configDB.Database)
	ctx := context.Background()

	suffix := primitive.NewObjectID().Hex()[16:]
	owner, name := "signupowner"+suffix, "signupteam"+suffix
	_, err := db.Collection("team_users").InsertOne(ctx, bson.M{"username": name, "owner": owner})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.Collection("team_users").DeleteMany(ctx, bson.M{"owner": owner})
		_, _ = db.Collection("admins").DeleteMany(ctx, bson.M{"username": name})
	})
	t.Setenv("API_KEY", "signup-test-key")

	raw, err := json.Marshal(map[string]string{"username": name, "password": "p", "api_key": "signup-test-key"})
	require.NoError(t, err)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/signup", func(c *gin.Context) { SignUp(c, db, client, nil) })
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/signup", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	assert.NotEqual(t, http.StatusOK, w.Code, w.Body.String())
	count, err := db.Collection("admins").CountDocuments(ctx, bson.M{"username": name})
	require.NoError(t, err)
	assert.Zero(t, count, "admin %q must not be created while a team user holds the name", name)
}

func TestSignUp_CreateUserErrors(t *testing.T) {
	mongoURL := os.Getenv("MONGODB_URL_TESTS")
	if mongoURL == "" {
		t.Skip("MONGODB_URL_TESTS not set, skipping Mongo-dependent test")
	}
	client, _ := mongod.ConnectToDatabase(mongoURL)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	ctx := context.Background()

	// The validator rejects every admin document, so the insert fails while the username lookup works.
	db := client.Database("signup_errors_" + primitive.NewObjectID().Hex())
	t.Cleanup(func() { _ = db.Drop(ctx) })
	rejectAll := options.CreateCollection().SetValidator(bson.M{"never_set": bson.M{"$exists": true}})
	require.NoError(t, db.CreateCollection(ctx, "admins", rejectAll))

	t.Setenv("API_KEY", "signup-test-key")
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/signup", func(c *gin.Context) { SignUp(c, db, client, nil) })

	tests := []struct {
		name     string
		password string
		code     int
		body     string
	}{
		{"password over the bcrypt limit", strings.Repeat("p", 73), http.StatusBadRequest, `{"error":"password must be at most 72 bytes"}`},
		{"insert fails", strings.Repeat("p", 72), http.StatusInternalServerError, `{"error":"failed to create user"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]string{"username": "signuperrors", "password": tt.password, "api_key": "signup-test-key"})
			require.NoError(t, err)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/signup", bytes.NewReader(raw)))
			assert.Equal(t, tt.code, w.Code)
			assert.JSONEq(t, tt.body, w.Body.String())
		})
	}
}

func TestSignUp_EmptyCredentials_Rejected(t *testing.T) {
	t.Setenv("API_KEY", "signup-test-key")
	gin.SetMode(gin.TestMode)
	router := gin.New()
	// Without a database: the request must be refused before anything is looked up or saved.
	router.POST("/signup", func(c *gin.Context) { SignUp(c, nil, nil, nil) })

	bodies := map[string]string{
		"empty password":        `{"username":"admin","password":"","api_key":"signup-test-key"}`,
		"mistyped password key": `{"username":"admin","pass":"secret","api_key":"signup-test-key"}`,
		"empty username":        `{"username":"","password":"secret","api_key":"signup-test-key"}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(body)))
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.JSONEq(t, `{"error":"username and password are required"}`, w.Body.String())
		})
	}
}

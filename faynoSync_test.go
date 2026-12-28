package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"faynoSync/mongod"
	"faynoSync/redisdb"
	"faynoSync/server/handler"
	"faynoSync/server/handler/info"
	"faynoSync/server/model"
	"faynoSync/server/utils"
	"faynoSync/server/utils/storage"
	"faynoSync/server/webhooks"

	faynosync "github.com/ku9nov/faynosync-sdk-go"

	"github.com/beevik/etree"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/x/mongo/driver/connstring"
)

var (
	client        *mongo.Client
	appDB         mongod.AppRepository
	mongoDatabase *mongo.Database
	configDB      connstring.ConnString
	apiKey        string
	apiUrl        string
	s3Endpoint    string
	s3Bucket      string
	redisClient   *redis.Client
	stopWebhooks  context.CancelFunc
)

func TestMain(m *testing.M) {
	// Set up resources before running tests
	setup()
	// Run the tests
	code := m.Run()
	teardown()
	os.Exit(code)
}

func checkFileContent(t *testing.T, url string) string {
	client := &http.Client{
		Timeout: 10 * time.Second,
	}
	// GCS serves public objects from Google's edge cache for max-age, so an overwritten feed reads stale without a unique query.
	if viper.GetString("STORAGE_DRIVER") == "gcp" {
		url = fmt.Sprintf("%s?nocache=%d", url, time.Now().UnixNano())
	}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	// Read the response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	// Log the content of the file
	logrus.Infof("Content of %s:\n%s", url, string(body))
	return string(body)
}

func copyFile(src, dst string) {
	input, err := os.ReadFile(src)
	if err != nil {
		logrus.Errorf("Failed to read the file: %v", err)
		return
	}

	err = os.WriteFile(dst, input, 0644)
	if err != nil {
		logrus.Errorf("Failed to copy the file: %v", err)
		return
	}
}

func generateFile(filename, content string) {
	err := os.WriteFile(filename, []byte(content), 0644)
	if err != nil {
		logrus.Errorf("Failed to generate the file %s: %v", filename, err)
		return
	}
}

func removeFile(filename string) {
	err := os.Remove(filename)
	if err != nil {
		logrus.Errorf("Failed to remove the file: %v", err)
		return
	}
}

func assertSDKMatchesScenario(t *testing.T, expected map[string]interface{}, actual *faynosync.UpdateResponse) {
	t.Helper()

	require.Equal(t, expected["update_available"], actual.UpdateAvailable)
	require.Equal(t, expected["critical"], actual.Critical)
	if expectedIntermediate, ok := expected["is_intermediate_required"]; ok {
		require.Equal(t, expectedIntermediate, actual.IsIntermediateRequired)
	}
	if expectedRollback, ok := expected["possible_rollback"]; ok {
		rollbackField := reflect.ValueOf(actual).Elem().FieldByName("PossibleRollback")
		require.True(t, rollbackField.IsValid(), "expected field PossibleRollback to exist when possible_rollback is provided")
		require.Equal(t, reflect.Bool, rollbackField.Kind(), "expected field PossibleRollback to be bool when possible_rollback is provided")
		require.Equal(t, expectedRollback, rollbackField.Bool())
	}

	if expectedChangelog, ok := expected["changelog"]; ok {
		require.Equal(t, expectedChangelog, actual.Changelog)
	}

	if expectedURL, ok := expected["update_url"]; ok {
		require.Equal(t, expectedURL, actual.UpdateURL)
	}

	actualPackages := make(map[string]string, len(actual.PackageURLs))
	for _, pkg := range actual.PackageURLs {
		actualPackages[pkg.Package] = pkg.URL
	}

	for key, expectedValue := range expected {
		if !strings.HasPrefix(key, "update_url_") {
			continue
		}

		pkg := strings.TrimPrefix(key, "update_url_")
		require.Equal(t, expectedValue, actualPackages[pkg], "package URL mismatch for %s", pkg)
	}
}

func setup() {
	viper.SetConfigType("env")
	viper.SetConfigName(".env")
	// set the configuration file path
	viper.AddConfigPath(".")
	// read in the configuration file
	// Same as the API: the file is optional, environment variables (e.g. from Compose) take precedence
	if err := viper.ReadInConfig(); err != nil {
		logrus.Infoln(".env file not found, using system variables")
	}
	viper.AutomaticEnv()
	if viper.GetString(webhooks.EnvSecretsKey) == "" {
		viper.Set(webhooks.EnvSecretsKey, "test-secrets-encryption-key-0123456789")
	}
	// Create a single database connection
	s3Bucket = viper.GetString("S3_BUCKET_NAME")
	s3Endpoint = viper.GetString("S3_ENDPOINT")
	if viper.GetString("STORAGE_DRIVER") == "digitalocean" {
		s3Endpoint = fmt.Sprintf("https://%s.%s", s3Bucket, s3Endpoint)
	}
	if viper.GetString("STORAGE_DRIVER") == "gcp" {
		s3Endpoint = fmt.Sprintf("https://storage.googleapis.com/%s", s3Bucket)
	}
	apiUrl = viper.GetString("API_URL")
	client, configDB = mongod.ConnectToDatabase(viper.GetString("MONGODB_URL_TESTS"))
	if err := mongod.RunMigrationsUp(client, configDB.Database); err != nil {
		panic(err)
	}
	appDB = mongod.NewAppRepository(&configDB, client)
	mongoDatabase = client.Database(configDB.Database)
	redisConfig := redisdb.RedisConfig{
		Addr:     viper.GetString("REDIS_HOST") + ":" + viper.GetString("REDIS_PORT"),
		Password: viper.GetString("REDIS_PASSWORD"),
		// teardown flushes this database, so it must not be the one the API uses.
		DB: 15,
	}
	redisClient = redisdb.ConnectToRedis(redisConfig)
	var webhooksCtx context.Context
	webhooksCtx, stopWebhooks = context.WithCancel(context.Background())
	webhooks.Start(webhooksCtx, mongoDatabase, redisClient, appDB)
	os.Setenv("API_KEY", viper.GetString("API_KEY"))
	apiKey = viper.GetString("API_KEY")
	copyFile("LICENSE", "testapp.dmg")
	copyFile("LICENSE", "testapp.pkg")
	generateFile("RELEASES", "RELEASES FILE FOR WINDOWS sqirrel")
	generateFile("latest.yml", "latest file for windows electron-builder")
	generateFile("latest-mac.yml", "latest file for macos electron builder")
	copyFile("LICENSE", "test.zip")
	copyFile("LICENSE", "test.exe")

}

func teardown() {
	if redisClient != nil {
		err := redisClient.FlushDB(context.Background()).Err()
		if err != nil {
			logrus.Errorf("Failed to flush Redis DB: %v", err)
		} else {
			logrus.Infoln("Redis DB flushed successfully.")
		}
	}

	adminsCollection := mongoDatabase.Collection("admins")
	filter := bson.M{"username": bson.M{"$in": []string{"admin", "administrator"}}}

	// Delete the admin user from the collection
	_, err := adminsCollection.DeleteMany(context.TODO(), filter)
	if err != nil {
		logrus.Errorf("Failed to remove admin users: %v", err)
	}
	logrus.Infoln("Successfully removed admin users.")
	if stopWebhooks != nil {
		stopWebhooks()
	}
	client.Disconnect(context.Background())
	logrus.Infoln("MongoDB is disconnected.")
	removeFile("testapp.dmg")
	removeFile("testapp.pkg")
	removeFile("RELEASES")
	removeFile("latest.yml")
	removeFile("latest-mac.yml")
	removeFile("test.zip")
	removeFile("test.exe")
}

func generateDateRangeAndStats(startDate time.Time, days int) ([]interface{}, []interface{}) {
	var dateRange []interface{}
	var dailyStats []interface{}

	for i := 0; i < days; i++ {
		d := startDate.AddDate(0, 0, i).Format("2006-01-02")
		dateRange = append(dateRange, d)
		dailyStats = append(dailyStats, d)
	}
	return dateRange, dailyStats
}

func TestHealthCheck(t *testing.T) {

	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/health", func(c *gin.Context) {
		handler.HealthCheck(c)
	})

	req, _ := http.NewRequest("GET", "/health", nil)

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	var body struct {
		Status string `json:"status"`
		Checks map[string]struct {
			Status string `json:"status"`
		} `json:"checks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.NotEqual(t, "unhealthy", body.Status)
	assert.Equal(t, "ok", body.Checks["mongodb"].Status)
	assert.Equal(t, "ok", body.Checks["redis"].Status)
}

func TestAuthRateLimits(t *testing.T) {
	require.NotNil(t, redisClient)
	ctx := context.Background()

	// Fixed windows reset on the minute; start early in one so no subtest straddles a boundary.
	if s := time.Now().Second(); s > 40 {
		time.Sleep(time.Duration(61-s) * time.Second)
	}

	const rlUser = "ratelimitadmin"
	const rlPassword = "ratelimit-password"

	resetLimits := func() {
		keys, err := redisClient.Keys(ctx, "auth:rl:*").Result()
		require.NoError(t, err)
		if len(keys) > 0 {
			require.NoError(t, redisClient.Del(ctx, keys...).Err())
		}
	}
	cleanup := func() {
		resetLimits()
		_, err := mongoDatabase.Collection("admins").DeleteOne(ctx, bson.M{"username": rlUser})
		require.NoError(t, err)
	}
	cleanup()
	t.Cleanup(cleanup)

	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router := gin.Default()
	router.POST("/signup", h.SignUp)
	router.POST("/login", h.Login)

	send := func(path, ip, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = ip + ":1234"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	login := func(ip, username, password string) *httptest.ResponseRecorder {
		return send("/login", ip, fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
	}
	signup := func(ip, username, key string) *httptest.ResponseRecorder {
		return send("/signup", ip, fmt.Sprintf(`{"username":%q,"password":%q,"api_key":%q}`, username, rlPassword, key))
	}
	assertLimited := func(t *testing.T, w *httptest.ResponseRecorder, maxRetryAfter int) {
		t.Helper()
		require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
		var retryAfter int
		_, err := fmt.Sscan(w.Header().Get("Retry-After"), &retryAfter)
		require.NoError(t, err)
		require.True(t, retryAfter > 0 && retryAfter <= maxRetryAfter, "Retry-After %d", retryAfter)
		assert.JSONEq(t, `{"error":"too many attempts, try again later"}`, w.Body.String())
	}

	t.Run("signup and login succeed under the limits", func(t *testing.T) {
		resetLimits()
		require.Equal(t, http.StatusOK, signup("10.1.0.1", rlUser, apiKey).Code)
		w := login("10.1.0.1", rlUser, rlPassword)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "token")
	})

	t.Run("successful login resets the per-username counter", func(t *testing.T) {
		resetLimits()
		for i := 0; i < 4; i++ {
			require.Equal(t, http.StatusUnauthorized, login(fmt.Sprintf("10.2.0.%d", i), rlUser, "wrong").Code)
		}
		require.Equal(t, http.StatusOK, login("10.2.1.1", rlUser, rlPassword).Code)
		for i := 0; i < 5; i++ {
			require.Equal(t, http.StatusUnauthorized, login(fmt.Sprintf("10.2.2.%d", i), rlUser, "wrong").Code)
		}
		assertLimited(t, login("10.2.3.1", rlUser, "wrong"), 60)
		assertLimited(t, login("10.2.3.2", rlUser, rlPassword), 60)
		require.Equal(t, http.StatusUnauthorized, login("10.2.3.3", "another-user", "wrong").Code)
	})

	t.Run("unknown username is limited like an existing one", func(t *testing.T) {
		resetLimits()
		for i := 0; i < 5; i++ {
			require.Equal(t, http.StatusUnauthorized, login(fmt.Sprintf("10.3.0.%d", i), "no-such-user", "wrong").Code)
		}
		assertLimited(t, login("10.3.1.1", "no-such-user", "wrong"), 60)
	})

	t.Run("per-IP login limit", func(t *testing.T) {
		resetLimits()
		for i := 0; i < 10; i++ {
			require.Equal(t, http.StatusUnauthorized, login("10.4.0.1", fmt.Sprintf("user-%d", i), "wrong").Code)
		}
		assertLimited(t, login("10.4.0.1", rlUser, rlPassword), 60)
		require.Equal(t, http.StatusOK, login("10.4.0.2", rlUser, rlPassword).Code)
	})

	t.Run("per-IP signup limit", func(t *testing.T) {
		resetLimits()
		for i := 0; i < 5; i++ {
			require.Equal(t, http.StatusUnauthorized, signup("10.5.0.1", rlUser, "wrong").Code)
		}
		assertLimited(t, signup("10.5.0.1", rlUser, apiKey), 3600)
		require.Equal(t, http.StatusUnauthorized, signup("10.5.0.2", rlUser, "wrong").Code)
	})

	t.Run("global signup limit", func(t *testing.T) {
		resetLimits()
		for i := 0; i < 20; i++ {
			require.Equal(t, http.StatusUnauthorized, signup(fmt.Sprintf("10.6.0.%d", i), rlUser, "wrong").Code)
		}
		assertLimited(t, signup("10.6.1.1", rlUser, "wrong"), 3600)
	})
}

func TestFailedSignUp(t *testing.T) {
	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/signup", func(c *gin.Context) {
		handler.SignUp(c)
	})

	payload := `{"username": "admin", "password": "password", "api_key": "UHp3aKb40poKZluZByWQ"}`
	req, err := http.NewRequest("POST", "/signup", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"wrong api key"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestSignUp(t *testing.T) {
	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/signup", func(c *gin.Context) {
		handler.SignUp(c)
	})

	regKey := os.Getenv("API_KEY")
	payload := fmt.Sprintf(`{"username": "admin", "password": "password", "api_key": "%s"}`, regKey)
	req, err := http.NewRequest("POST", "/signup", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"result":"Successfully created admin user."}`
	assert.Equal(t, expected, w.Body.String())
}

func TestSignUpSecondUser(t *testing.T) {
	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/signup", func(c *gin.Context) {
		handler.SignUp(c)
	})

	regKey := os.Getenv("API_KEY")
	payload := fmt.Sprintf(`{"username": "administrator", "password": "password", "api_key": "%s"}`, regKey)
	req, err := http.NewRequest("POST", "/signup", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"result":"Successfully created admin user."}`
	assert.Equal(t, expected, w.Body.String())
}

func TestFailedLogin(t *testing.T) {

	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/login", func(c *gin.Context) {
		handler.Login(c)
	})

	// Create a JSON payload for the request
	payload := `{"username": "admin", "password": "password1"}`

	req, err := http.NewRequest("POST", "/login", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"invalid username or password"}`
	assert.Equal(t, expected, w.Body.String())
}

var authToken string

func TestLogin(t *testing.T) {

	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/login", func(c *gin.Context) {
		handler.Login(c)
	})

	// Create a JSON payload for the request
	payload := `{"username": "admin", "password": "password"}`

	req, err := http.NewRequest("POST", "/login", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check that the "token" key exists in the response.
	token, tokenExists := response["token"]
	assert.True(t, tokenExists)

	var ok bool
	authToken, ok = token.(string)
	require.True(t, ok, w.Body.String())

	// Check that the authToken variable has been set (assuming authToken is a global variable).
	assert.NotEmpty(t, authToken)
}

var authTokenSecondUser string

func TestLoginSecondUser(t *testing.T) {

	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/login", func(c *gin.Context) {
		handler.Login(c)
	})

	// Create a JSON payload for the request
	payload := `{"username": "administrator", "password": "password"}`

	req, err := http.NewRequest("POST", "/login", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check that the "token" key exists in the response.
	token, tokenExists := response["token"]
	assert.True(t, tokenExists)

	var ok bool
	authTokenSecondUser, ok = token.(string)
	require.True(t, ok, w.Body.String())

	// Check that the authTokenSecondUser variable has been set (assuming authTokenSecondUser is a global variable).
	assert.NotEmpty(t, authTokenSecondUser)
}

func TestListApps(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/app/list", func(c *gin.Context) {
		handler.ListApps(c)
	})

	// Create a POST request for the /app/list endpoint.
	req, err := http.NewRequest("GET", "/app/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"apps":null}`
	assert.Equal(t, expected, w.Body.String())
}

func TestListAppsWithInvalidToken(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/app/list", func(c *gin.Context) {
		handler.ListApps(c)
	})

	tests := []struct {
		name      string
		modifyFn  func(token string) string
		expectErr bool
	}{
		{
			name: "Modified header",
			modifyFn: func(token string) string {
				parts := strings.Split(token, ".")
				parts[0] = parts[0][:len(parts[0])-1] + "X" // Modify header
				return strings.Join(parts, ".")
			},
			expectErr: true,
		},
		{
			name: "Modified payload",
			modifyFn: func(token string) string {
				parts := strings.Split(token, ".")
				parts[1] = parts[1][:len(parts[1])-1] + "Y" // Modify payload
				return strings.Join(parts, ".")
			},
			expectErr: true,
		},
		{
			name: "Modified signature",
			modifyFn: func(token string) string {
				parts := strings.Split(token, ".")
				parts[2] = parts[2][:len(parts[2])-1] + "Z" // Modify signature
				return strings.Join(parts, ".")
			},
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			modifiedToken := tt.modifyFn(authToken)

			logrus.Infof("Testing with token: %s", modifiedToken)

			req, err := http.NewRequest("GET", "/app/list", nil)
			if err != nil {
				t.Fatal(err)
			}

			req.Header.Set("Authorization", "Bearer "+modifiedToken)

			router.ServeHTTP(w, req)

			logrus.Infof("Status code for %s: %d", tt.name, w.Code)
			logrus.Infof("Response body: %s", w.Body.String())

			if tt.expectErr {
				assert.Equal(t, http.StatusUnauthorized, w.Code)
			} else {
				assert.Equal(t, http.StatusOK, w.Code)
			}
		})
	}
}

var idTestappApp string
var idPublicTestappApp string

func TestAppCreate(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.CreateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app": "testapp", "private": "true", "tuf": "true", "reports": "true"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/create endpoint
	req, err := http.NewRequest("POST", "/app/create", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createAppResult.Created" key in the response
	id, idExists := response["createAppResult.Created"]
	assert.True(t, idExists)
	idTestappApp = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idTestappApp)
}

var keyValueReportKeyTestapp string

func TestListReportKeys(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/report-keys/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.ListReportKeys(c)
	})

	req, err := http.NewRequest("GET", "/report-keys/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	type ReportKeyResponse struct {
		ReportKeys []model.ReportKeyListItem `json:"report_keys"`
	}
	var actual ReportKeyResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	if !assert.Len(t, actual.ReportKeys, 1) {
		return
	}
	item := actual.ReportKeys[0]
	assert.Equal(t, "testapp", item.AppName)
	assert.True(t, strings.HasPrefix(item.KeyValue, utils.ReportKeyPrefix))
	assert.Len(t, item.KeyValue, len(utils.ReportKeyPrefix)+64)
	keyValueReportKeyTestapp = item.KeyValue
}

func TestRegenerateReportKey(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/report-keys/regenerate", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.RegenerateReportKey(c)
	})

	payload := `{"app_id": "` + idTestappApp + `"}`
	req, err := http.NewRequest("POST", "/report-keys/regenerate", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authToken)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, idTestappApp, response["app_id"])
	assert.NotEqual(t, keyValueReportKeyTestapp, response["key_value"].(string))
	assert.True(t, strings.HasPrefix(response["key_value"].(string), utils.ReportKeyPrefix))
	assert.Len(t, response["key_value"].(string), len(utils.ReportKeyPrefix)+64)
	keyValueReportKeyTestapp = response["key_value"].(string)
}
func TestFailedRegenerateReportKeyWithSecondaryUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/report-keys/regenerate", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.RegenerateReportKey(c)
	})

	payload := `{"app_id": "` + idTestappApp + `"}`
	req, err := http.NewRequest("POST", "/report-keys/regenerate", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "app_name not found in apps_meta collection", response["error"].(string))
}
func TestListReportKeysWithSecondaryUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/report-keys/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.ListReportKeys(c)
	})

	req, err := http.NewRequest("GET", "/report-keys/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	type ReportKeyResponse struct {
		ReportKeys []model.ReportKeyListItem `json:"report_keys"`
	}
	var actual ReportKeyResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	if !assert.Len(t, actual.ReportKeys, 0) {
		t.Fatal("Expected 0 report keys")
	}
}

func TestCreatePublicApp(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", func(c *gin.Context) {
		handler.CreateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app": "public testapp", "reports": "true", "cdn": "true"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/create endpoint
	req, err := http.NewRequest("POST", "/app/create", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createAppResult.Created" key in the response
	idPublic, idExists := response["createAppResult.Created"]
	assert.True(t, idExists)
	idPublicTestappApp = idPublic.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idTestappApp)
}

var idTestappAppWithUpdaters string

func TestCreateAppWithUpdaters(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", func(c *gin.Context) {
		handler.CreateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app": "updaters"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/create endpoint
	req, err := http.NewRequest("POST", "/app/create", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createAppResult.Created" key in the response
	id, idExists := response["createAppResult.Created"]
	assert.True(t, idExists)
	idTestappAppWithUpdaters = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idTestappAppWithUpdaters)
}

func TestSecondaryAppCreate(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", func(c *gin.Context) {
		handler.CreateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app": "testapp"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/create endpoint
	req, err := http.NewRequest("POST", "/app/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"app with this name already exists"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

var uploadedFirstApp string

func TestUpload(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePath := "LICENSE"
	file, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	// Create a multipart/form-data request with the file.
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(part, file)
	if err != nil {
		t.Fatal(err)
	}
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app_name": "testapp", "version": "0.0.1.137"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request for the /upload endpoint.
	req, err := http.NewRequest("POST", "/upload", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data.
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	logrus.Infof("Response Body after unmarshaling: %+v", response)
	// Check that the "token" key exists in the response.
	id, idExists := response["uploadResult.Uploaded"]
	assert.True(t, idExists)

	uploadedFirstApp = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, uploadedFirstApp)
}

func TestUploadDuplicateApp(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePath := "LICENSE"
	file, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	// Create a multipart/form-data request with the file.
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(part, file)
	if err != nil {
		t.Fatal(err)
	}
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app_name": "testapp", "version": "0.0.1.137"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request for the /upload endpoint.
	req, err := http.NewRequest("POST", "/upload", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data.
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code (expecting 409).
	assert.Equal(t, http.StatusConflict, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"app with this name, version, platform, architecture and extension already exists"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestDeleteApp(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	// Create a POST request for the /apps/delete endpoint.
	req, err := http.NewRequest("DELETE", "/apps/delete?id="+uploadedFirstApp, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteSpecificAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestListChannels(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/channel/list", func(c *gin.Context) {
		handler.ListChannels(c)
	})

	// Create a POST request for the /channel/list endpoint.
	req, err := http.NewRequest("GET", "/channel/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"channels":null}`
	assert.Equal(t, expected, w.Body.String())
}

var idNightlyChannel string
var idStableChannel string

func TestChannelCreateNightly(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/create", func(c *gin.Context) {
		handler.CreateChannel(c)
	})

	payload := `{
		"channel": "nightly"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/channel/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createChannelResult.Created" key in the response
	id, idExists := response["createChannelResult.Created"]
	assert.True(t, idExists)
	idNightlyChannel = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idNightlyChannel)
}
func TestChannelCreateWithWrongName(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/create", func(c *gin.Context) {
		handler.CreateChannel(c)
	})

	payload := `{
		"channel": "nightly *"
	}`

	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/channel/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 400).
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"invalid channel name"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}
func TestSecondaryChannelCreateNightly(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/create", func(c *gin.Context) {
		handler.CreateChannel(c)
	})

	payload := `{
		"channel": "nightly"
	}`

	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/channel/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"channel with this name already exists"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestChannelCreateStable(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/create", func(c *gin.Context) {
		handler.CreateChannel(c)
	})

	payload := `{
		"channel": "stable"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/channel/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createChannelResult.Created" key in the response
	id, idExists := response["createChannelResult.Created"]
	assert.True(t, idExists)
	idStableChannel = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idStableChannel)
}

func TestUploadAppWithoutChannel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePath := "LICENSE"
	file, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	// Create a multipart/form-data request with the file.
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(part, file)
	if err != nil {
		t.Fatal(err)
	}
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app_name": "testapp", "version": "0.0.1.137"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request for the upload endpoint.
	req, err := http.NewRequest("POST", "/upload", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data.
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"you have a created channels, setting channel is required"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestListPlatforms(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/platform/list", func(c *gin.Context) {
		handler.ListPlatforms(c)
	})

	// Create a POST request for the /platform/list endpoint.
	req, err := http.NewRequest("GET", "/platform/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"platforms":null}`
	assert.Equal(t, expected, w.Body.String())
}

var platformId string

func TestPlatformCreate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "universalPlatform"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	id, idExists := response["createPlatformResult.Created"]
	assert.True(t, idExists)
	platformId = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, platformId)
}

var platformIdWindows string

func TestPlatformCreateWindows(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "windows"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	id, idExists := response["createPlatformResult.Created"]
	assert.True(t, idExists)
	platformIdWindows = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, platformIdWindows)
}

func TestUpdatePlatformWindows(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"platform":"windows",
		"updaters": [
			{ "type": "manual", "default": false },
			{ "type": "squirrel_windows", "default": true },
			{ "type": "electron-builder", "default": false }
		]
	}`, platformIdWindows)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateChannelResult.Updated" key in the response
	updated, exists := response["updatePlatformResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

var platformIdMacos string

func TestPlatformCreateMacos(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "macos"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	id, idExists := response["createPlatformResult.Created"]
	assert.True(t, idExists)
	platformIdMacos = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, platformIdMacos)
}

var platformIdMacosTauri string

func TestPlatformCreateMacosTauri(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "macosTauri",
		"updaters": [
			{ "type": "manual", "default": false },
			{ "type": "tauri", "default": true }
		]
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	id, idExists := response["createPlatformResult.Created"]
	assert.True(t, idExists)
	platformIdMacosTauri = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, platformIdMacosTauri)
}

func TestUpdatePlatformMacos(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"platform":"macos",
		"updaters": [
			{ "type": "manual", "default": false },
			{ "type": "squirrel_darwin", "default": true },
			{ "type": "electron-builder", "default": false },
			{ "type": "tauri", "default": false }
		]
	}`, platformIdMacos)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateChannelResult.Updated" key in the response
	updated, exists := response["updatePlatformResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

var platformIdMacosSquirrel string

func TestPlatformCreateMacosSquirrel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "macosSquirrel"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	id, idExists := response["createPlatformResult.Created"]
	assert.True(t, idExists)
	platformIdMacosSquirrel = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, platformIdMacosSquirrel)
}

func TestUpdatePlatformMacosSquirrel(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"platform":"macosSquirrel",
		"updaters": [
			{ "type": "manual", "default": false },
			{ "type": "squirrel_darwin", "default": true },
			{ "type": "electron-builder", "default": false }
		]
	}`, platformIdMacosSquirrel)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateChannelResult.Updated" key in the response
	updated, exists := response["updatePlatformResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

func TestSecondaryPlatformCreate(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "universalPlatform"
	}`

	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"platform with this name already exists"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

var secondPlatformId string

func TestCreateSecondPlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "secondPlatform"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	id, idExists := response["createPlatformResult.Created"]
	assert.True(t, idExists)
	secondPlatformId = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, secondPlatformId)
}

func TestUploadAppWithoutPlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePath := "LICENSE"
	file, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	// Create a multipart/form-data request with the file.
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(part, file)
	if err != nil {
		t.Fatal(err)
	}
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app_name": "testapp", "version": "0.0.1.137", "channel": "nightly"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request for the upload endpoint.
	req, err := http.NewRequest("POST", "/upload", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data.
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"you have a created platforms, setting platform is required"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestListArchs(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /arch/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/arch/list", func(c *gin.Context) {
		handler.ListArchs(c)
	})

	// Create a POST request for the /arch/list endpoint.
	req, err := http.NewRequest("GET", "/arch/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"archs":null}`
	assert.Equal(t, expected, w.Body.String())
}

var archId string

func TestArchCreate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/create", func(c *gin.Context) {
		handler.CreateArch(c)
	})

	payload := `{
		"arch": "universalArch"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/arch/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	id, idExists := response["createArchResult.Created"]
	assert.True(t, idExists)
	archId = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, archId)
}
func TestSecondaryArchCreate(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/create", func(c *gin.Context) {
		handler.CreateArch(c)
	})

	payload := `{
		"arch": "universalArch"
	}`

	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/arch/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"arch with this name already exists"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

var secondArchId string

func TestCreateSecondArch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/create", func(c *gin.Context) {
		handler.CreateArch(c)
	})

	payload := `{
		"arch": "secondArch"
	}`

	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/arch/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	id, idExists := response["createArchResult.Created"]
	assert.True(t, idExists)
	secondArchId = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, secondArchId)
}

func TestUploadAppWithoutArch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePath := "LICENSE"
	file, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	// Create a multipart/form-data request with the file.
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(part, file)
	if err != nil {
		t.Fatal(err)
	}
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app_name": "testapp", "version": "0.0.1.137", "channel": "nightly", "platform": "universalPlatform"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request for the upload endpoint.
	req, err := http.NewRequest("POST", "/upload", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data.
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"you have a created archs, setting arch is required"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

var uploadedAppIDs []string

func TestMultipleUpload(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePaths := []string{"testapp.dmg", "testapp.pkg", "LICENSE"}
	for _, filePath := range filePaths {
		file, err := os.Open(filePath)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		combinations := []struct {
			AppName     string
			AppVersion  string
			ChannelName string
			Published   bool
			Critical    bool
			Platform    string
			Arch        string
		}{
			{"public testapp", "0.0.1.137", "nightly", true, false, "universalPlatform", "universalArch"},
			{"testapp", "0.0.2.137", "nightly", true, false, "universalPlatform", "universalArch"},
			{"testapp", "0.0.3.137", "nightly", false, false, "universalPlatform", "universalArch"},
			{"testapp", "0.0.4.137", "stable", true, true, "universalPlatform", "universalArch"},
			{"testapp", "0.0.5.137", "stable", false, false, "universalPlatform", "universalArch"},
		}

		// Iterate through the combinations and upload the file for each combination.
		for _, combo := range combinations {
			w := httptest.NewRecorder()
			// Reset the request body for each iteration.
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			part, err := writer.CreateFormFile("file", filepath.Base(filePath))
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(part, file)
			if err != nil {
				t.Fatal(err)
			}
			dataPart, err := writer.CreateFormField("data")
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"app_name": "%s", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "platform": "%s", "arch": "%s"}`, combo.AppName, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Platform, combo.Arch)
			_, err = dataPart.Write([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}

			// Close the writer to finalize the form
			err = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			// Create a POST request for the /upload endpoint with the current combination.
			req, err := http.NewRequest("POST", "/upload", body)
			if err != nil {
				t.Fatal(err)
			}

			// Set the Content-Type header for multipart/form-data.
			req.Header.Set("Content-Type", writer.FormDataContentType())

			// Set the Authorization header.
			req.Header.Set("Authorization", "Bearer "+authToken)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, http.StatusOK, w.Code)
			var response map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &response)
			if err != nil {
				t.Fatal(err)
			}

			id, idExists := response["uploadResult.Uploaded"]
			assert.True(t, idExists)

			// Check if the id already exists in the uploadedAppIDs array
			exists := false
			for _, val := range uploadedAppIDs {
				if val == id {
					exists = true
					break
				}
			}

			// If id does not exist in the array, append it
			if !exists {
				uploadedAppIDs = append(uploadedAppIDs, id.(string))
			}

			assert.True(t, idExists)
			assert.NotEmpty(t, id.(string))
		}
	}
}

var uploadedAppIDsWithUpdaters []string

func TestMultipleUploadWithUpdaters(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	combinations := []struct {
		AppName     string
		AppVersion  string
		ChannelName string
		Published   bool
		Critical    bool
		Platform    string
		Arch        string
		Updater     string
		FileName    string
		Signature   string
	}{
		{"updaters", "0.0.1.137", "nightly", false, false, "macosSquirrel", "universalArch", "squirrel_darwin", "testapp.dmg", ""},
		{"updaters", "0.0.2.137", "nightly", true, false, "macosSquirrel", "universalArch", "squirrel_darwin", "test.zip", ""},
		{"updaters", "0.0.1.137", "nightly", false, false, "macosTauri", "universalArch", "tauri", "test.zip", ""},
		{"updaters", "0.0.2.137", "nightly", true, false, "macosTauri", "universalArch", "tauri", "test.zip", "dW50cnVzdGVkU2lnbmF0dXJlVGhhdExvb2tzTGlrZUFsb25nU3RyaW5n=="},
		{"updaters", "0.0.3.137", "nightly", false, false, "macos", "universalArch", "electron-builder", "testapp.dmg", ""},
		{"updaters", "0.0.4.137", "nightly", true, false, "macos", "universalArch", "electron-builder", "latest-mac.yml", ""},
		{"updaters", "0.0.5.137", "stable", false, true, "windows", "universalArch", "squirrel_windows", "test.exe", ""},
		{"updaters", "0.0.6.137", "stable", true, false, "windows", "universalArch", "squirrel_windows", "RELEASES", ""},
		{"updaters", "0.0.7.137", "stable", false, false, "windows", "universalArch", "electron-builder", "test.exe", ""},
		{"updaters", "0.0.8.137", "stable", true, false, "windows", "universalArch", "electron-builder", "latest.yml", ""},
	}

	// Iterate through the combinations and upload the file for each combination.
	for _, combo := range combinations {
		logrus.Infoln("Uploading this combo:", combo)
		filePath := combo.FileName
		file, err := os.Open(filePath)

		if err != nil {
			t.Fatal(err)
		}

		defer file.Close()
		w := httptest.NewRecorder()
		// Reset the request body for each iteration.
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, err := writer.CreateFormFile("file", filepath.Base(filePath))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(part, file)
		if err != nil {
			t.Fatal(err)
		}
		dataPart, err := writer.CreateFormField("data")
		if err != nil {
			t.Fatal(err)
		}
		payload := fmt.Sprintf(`{"app_name": "%s", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "platform": "%s", "arch": "%s", "updater": "%s", "signature": "%s"}`, combo.AppName, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Platform, combo.Arch, combo.Updater, combo.Signature)
		logrus.Infoln("Payload: ", payload)
		_, err = dataPart.Write([]byte(payload))
		if err != nil {
			t.Fatal(err)
		}

		// Close the writer to finalize the form
		err = writer.Close()
		if err != nil {
			t.Fatal(err)
		}
		// Create a POST request for the /upload endpoint with the current combination.
		req, err := http.NewRequest("POST", "/upload", body)
		if err != nil {
			t.Fatal(err)
		}

		// Set the Content-Type header for multipart/form-data.
		req.Header.Set("Content-Type", writer.FormDataContentType())

		// Set the Authorization header.
		req.Header.Set("Authorization", "Bearer "+authToken)
		// Serve the request using the Gin router.
		router.ServeHTTP(w, req)

		// Check if this combination should expect an error
		shouldExpectError := (combo.AppVersion == "0.0.1.137" && combo.FileName == "testapp.dmg") ||
			(combo.AppVersion == "0.0.3.137" && combo.FileName == "testapp.dmg") ||
			(combo.AppVersion == "0.0.5.137" && combo.FileName == "test.exe") ||
			(combo.AppVersion == "0.0.7.137" && combo.FileName == "test.exe") ||
			(combo.AppVersion == "0.0.1.137" && combo.FileName == "test.zip")

		if shouldExpectError {
			// Expect 400 status code for error cases
			assert.Equal(t, http.StatusBadRequest, w.Code)
			var response map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &response)
			if err != nil {
				t.Fatal(err)
			}
			// Check that there's an error message in the response
			errorMsg, hasError := response["error"]
			assert.True(t, hasError, "Expected error message in response")
			assert.NotEmpty(t, errorMsg, "Error message should not be empty")

			// Check specific error messages based on updater type
			var expectedErrorMsg string
			switch combo.Updater {
			case "squirrel_windows":
				expectedErrorMsg = "squirrel windows updater requires a RELEASES file for update functionality. Please include a RELEASES file in your upload"
			case "electron-builder":
				expectedErrorMsg = "electron-builder updater requires a YML/YAML file for update functionality. Please include a .yml or .yaml file in your upload"
			case "squirrel_darwin":
				expectedErrorMsg = "squirrel darwin updater requires a ZIP archive for update functionality. Please include a ZIP file in your upload"
			case "tauri":
				expectedErrorMsg = "tauri updater requires a signature parameter for update functionality. Please include a signature in your request"
			}

			if expectedErrorMsg != "" {
				assert.Equal(t, expectedErrorMsg, errorMsg, "Expected specific error message for %s updater", combo.Updater)
			}
		} else {
			// Check the response status code for successful cases
			assert.Equal(t, http.StatusOK, w.Code)
			var response map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &response)
			if err != nil {
				t.Fatal(err)
			}

			id, idExists := response["uploadResult.Uploaded"]
			assert.True(t, idExists)

			// Check if the id already exists in the uploadedAppIDsWithUpdaters array
			exists := false
			for _, val := range uploadedAppIDsWithUpdaters {
				if val == id {
					exists = true
					break
				}
			}

			// If id does not exist in the array, append it
			if !exists {
				uploadedAppIDsWithUpdaters = append(uploadedAppIDsWithUpdaters, id.(string))
			}

			assert.True(t, idExists)
			assert.NotEmpty(t, id.(string))
		}
	}

}

func TestCheckVersionWithUpdaters(t *testing.T) {
	router := gin.Default()
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/checkVersion", func(c *gin.Context) {
		handler.FindLatestVersion(c)
	})
	// Define test scenarios.
	testScenarios := []struct {
		AppName      string
		Version      string
		ChannelName  string
		ExpectedJSON map[string]interface{}
		ExpectedCode int
		Published    bool
		Platform     string
		Arch         string
		TestName     string
		Owner        string
		Updater      string
		ExpectedBody string
	}{
		{
			AppName:      "updaters",
			Version:      "0.0.2.137",
			ChannelName:  "nightly",
			ExpectedJSON: map[string]interface{}{"status": "no_content"},
			ExpectedCode: http.StatusNoContent,
			Platform:     "macosSquirrel",
			Arch:         "universalArch",
			TestName:     "SquirrelDarwinUpdateNotAvailable",
			Owner:        "admin",
			Updater:      "squirrel_darwin",
		},
		{
			AppName:     "updaters",
			Version:     "0.0.1.135",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"critical":         false,
				"update_available": true,
				"url":              fmt.Sprintf("%s/%s", s3Endpoint, "updaters-admin/nightly/macosSquirrel/universalArch/updaters-0.0.2.137.zip"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "macosSquirrel",
			Arch:         "universalArch",
			TestName:     "SquirrelDarwinUpdateAvailable",
			Owner:        "admin",
			Updater:      "squirrel_darwin",
		},
		{
			AppName:      "updaters",
			Version:      "0.0.2.137",
			ChannelName:  "nightly",
			ExpectedJSON: map[string]interface{}{"status": "no_content"},
			ExpectedCode: http.StatusNoContent,
			Platform:     "macosTauri",
			Arch:         "universalArch",
			TestName:     "TauriUpdateNotAvailable",
			Owner:        "admin",
			Updater:      "tauri",
		},
		{
			AppName:     "updaters",
			Version:     "0.0.1.135",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"signature": "dW50cnVzdGVkU2lnbmF0dXJlVGhhdExvb2tzTGlrZUFsb25nU3RyaW5n==",
				"version":   "0.0.2.137",
				"critical":  false,
				"url":       fmt.Sprintf("%s/%s", s3Endpoint, "updaters-admin/nightly/macosTauri/universalArch/updaters-0.0.2.137.zip"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "macosTauri",
			Arch:         "universalArch",
			TestName:     "TauriUpdateAvailable",
			Owner:        "admin",
			Updater:      "tauri",
		},
		{
			AppName:      "updaters",
			Version:      "0.0.4.137",
			ChannelName:  "nightly",
			ExpectedJSON: map[string]interface{}{"status": "no_content"},
			ExpectedCode: http.StatusNoContent,
			// Published:    false,
			Platform: "macos",
			Arch:     "universalArch",
			TestName: "ElectronBuilderMacosUpdateNotAvailable",
			Owner:    "admin",
			Updater:  "electron-builder",
		},
		{
			AppName:     "updaters",
			Version:     "0.0.1.133",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"critical":         false,
				"update_available": true,
				"update_url_yml":   fmt.Sprintf("%s/%s", s3Endpoint, "electron-builder/updaters-admin/0.0.4.137/nightly/macos/universalArch/latest-mac.yml"),
			},
			ExpectedCode: http.StatusFound,
			// Published:    false,
			Platform:     "macos",
			Arch:         "universalArch",
			TestName:     "ElectronBuilderMacosUpdateAvailable",
			Owner:        "admin",
			Updater:      "electron-builder",
			ExpectedBody: "latest file for macos electron builder",
		},
		{
			AppName:      "updaters",
			Version:      "0.0.8.137",
			ChannelName:  "stable",
			ExpectedJSON: map[string]interface{}{"status": "no_content"},
			ExpectedCode: http.StatusNoContent,
			// Published:    false,
			Platform: "windows",
			Arch:     "universalArch",
			TestName: "ElectronBuilderWindowsUpdateNotAvailable",
			Owner:    "admin",
			Updater:  "electron-builder",
		},
		{
			AppName:     "updaters",
			Version:     "0.0.1.131",
			ChannelName: "stable",
			ExpectedJSON: map[string]interface{}{
				"status": "redirect",
				"url":    fmt.Sprintf("%s/%s", s3Endpoint, "electron-builder/updaters-admin/0.0.8.137/stable/windows/universalArch/latest.yml"),
			},
			ExpectedCode: http.StatusFound,
			// Published:    false,
			Platform:     "windows",
			Arch:         "universalArch",
			TestName:     "ElectronBuilderWindowsUpdateAvailable",
			Owner:        "admin",
			Updater:      "electron-builder",
			ExpectedBody: "latest file for windows electron-builder",
		},
	}

	for _, scenario := range testScenarios {
		t.Run(scenario.TestName, func(t *testing.T) {
			w := httptest.NewRecorder()

			// Create a GET request for checking the version.
			req, err := http.NewRequest("GET", fmt.Sprintf("/checkVersion?app_name=%s&version=%s&channel=%s&platform=%s&arch=%s&owner=%s&updater=%s", scenario.AppName, scenario.Version, scenario.ChannelName, scenario.Platform, scenario.Arch, scenario.Owner, scenario.Updater), nil)
			if err != nil {
				t.Fatal(err)
			}

			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, scenario.ExpectedCode, w.Code)
			fmt.Println("Code: , Response: ", w.Code, w.Body.String())

			switch scenario.ExpectedCode {
			case http.StatusNoContent:
				// For 204, we expect either empty body or {"status": "no_content"}
				if len(w.Body.Bytes()) == 0 {
					// Empty body is fine for 204
					return
				}
				fmt.Println("Content: ", w.Body.String())
				// If there's content, it should be {"status": "no_content"}
				var actual map[string]interface{}
				err = json.Unmarshal(w.Body.Bytes(), &actual)
				if err != nil {
					t.Fatal(err)
				}
				expectedNoContent := map[string]interface{}{"status": "no_content"}
				assert.Equal(t, expectedNoContent, actual)
			case http.StatusFound:
				// For 302 Found (redirect), check the Location header and HTML body
				locationHeader := w.Header().Get("Location")
				logrus.Infof("Location Header: %s", locationHeader)
				if locationHeader != "" {
					// If Location header is set, that's the redirect URL
					var expectedURL string
					if url, exists := scenario.ExpectedJSON["url"]; exists {
						expectedURL = url.(string)
					} else if updateURL, exists := scenario.ExpectedJSON["update_url_yml"]; exists {
						expectedURL = updateURL.(string)
					} else {
						t.Fatal("Neither 'url' nor 'update_url_yml' found in ExpectedJSON")
					}
					assert.Equal(t, expectedURL, locationHeader)
					body := checkFileContent(t, locationHeader)
					logrus.Infof("asserting that body: %s, contains: %s", body, scenario.ExpectedBody)
					assert.Contains(t, body, scenario.ExpectedBody)
				} else {
					// If no Location header, check HTML body for redirect link
					body := w.Body.String()
					expectedURL := scenario.ExpectedJSON["url"].(string)
					// Check if the expected URL is present in the HTML body
					assert.Contains(t, body, expectedURL)
				}
			default:
				// For other status codes, parse and compare JSON
				var actual map[string]interface{}
				logrus.Infoln("Body: ", w.Body.String())
				err = json.Unmarshal(w.Body.Bytes(), &actual)
				if err != nil {
					t.Fatal(err)
				}

				// Compare the response with the expected values.
				assert.Equal(t, scenario.ExpectedJSON, actual)
			}
		})
	}
}

// ============================================================================
// Sparkle & Velopack full interactive flow (self-contained block).
// Two dedicated apps, 5 versions each, mixed publish/critical/changelog across
// two platforms, publish/unpublish toggles, and materialized-feed verification
// on S3 — including per-platform/per-channel isolation (regression for the
// multi-platform materialization bug). Cleans up its own app + version docs.
// Reuses channels (nightly/stable), platforms (macos/macosSquirrel/windows) and
// arch (universalArch) created earlier in the ordered suite.
// ============================================================================

type updaterFeedFile struct {
	name    string
	content []byte
}

func updaterFlowRouter() *gin.Engine {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", func(c *gin.Context) { h.CreateApp(c) })
	router.POST("/upload", func(c *gin.Context) { h.UploadApp(c) })
	router.POST("/upload/init", func(c *gin.Context) { h.InitPresignedUpload(c) })
	router.POST("/upload/complete", func(c *gin.Context) { h.CompletePresignedUpload(c) })
	router.POST("/apps/update", func(c *gin.Context) { h.UpdateSpecificApp(c) })
	router.POST("/artifact/delete", func(c *gin.Context) { h.DeleteSpecificArtifactOfApp(c) })
	router.DELETE("/apps/delete", func(c *gin.Context) { h.DeleteSpecificVersionOfApp(c) })
	router.DELETE("/app/delete", func(c *gin.Context) { h.DeleteApp(c) })
	return router
}

func doUpdaterRequest(t *testing.T, router *gin.Engine, path, payload string, files []updaterFeedFile) *httptest.ResponseRecorder {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	for _, f := range files {
		part, err := writer.CreateFormFile("file", f.name)
		require.NoError(t, err)
		_, err = part.Write(f.content)
		require.NoError(t, err)
	}
	dataPart, err := writer.CreateFormField("data")
	require.NoError(t, err)
	_, err = dataPart.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	req, err := http.NewRequest("POST", path, body)
	require.NoError(t, err)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+authToken)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// cleanupUpdaterApp removes the app through the delete API, so the feed files and
// artifacts it materialized in storage are erased the same way a real delete does.
func cleanupUpdaterApp(t *testing.T, appName string) {
	t.Helper()
	ctx := context.Background()
	var meta struct {
		ID primitive.ObjectID `bson:"_id"`
	}
	if err := mongoDatabase.Collection("apps_meta").FindOne(ctx, bson.M{"app_name": appName, "owner": "admin"}).Decode(&meta); err != nil {
		return
	}

	cursor, err := mongoDatabase.Collection("apps").Find(ctx, bson.M{"app_id": meta.ID})
	require.NoError(t, err)
	var versions []struct {
		ID primitive.ObjectID `bson:"_id"`
	}
	require.NoError(t, cursor.All(ctx, &versions))

	router := updaterFlowRouter()
	for _, v := range versions {
		w := doUpdaterDelete(t, router, "/apps/delete?id="+v.ID.Hex())
		require.Equal(t, http.StatusOK, w.Code, "delete version %s: %s", v.ID.Hex(), w.Body.String())
	}

	w := doUpdaterDelete(t, router, "/app/delete?id="+meta.ID.Hex())
	require.Equal(t, http.StatusOK, w.Code, "delete app %s: %s", appName, w.Body.String())
}

func doUpdaterDelete(t *testing.T, router *gin.Engine, path string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest("DELETE", path, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+authToken)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func createUpdaterApp(t *testing.T, router *gin.Engine, appName string) {
	t.Helper()
	w := doUpdaterRequest(t, router, "/app/create", fmt.Sprintf(`{"app": "%s"}`, appName), nil)
	require.Equal(t, http.StatusOK, w.Code, "create %s: %s", appName, w.Body.String())
}

func parseAppcastItems(t *testing.T, feed string) map[string]*etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(feed), "feed is not valid xml:\n%s", feed)
	out := map[string]*etree.Element{}
	for _, it := range doc.FindElements("//item") {
		if v := it.SelectElement("sparkle:version"); v != nil {
			out[strings.TrimSpace(v.Text())] = it
		}
	}
	return out
}

func TestSparkleUpdaterFlow(t *testing.T) {
	cleanupUpdaterApp(t, "sparkleapp")
	defer cleanupUpdaterApp(t, "sparkleapp")
	router := updaterFlowRouter()
	createUpdaterApp(t, router, "sparkleapp")

	appcast := func(zip, sv string) []byte {
		return []byte(fmt.Sprintf(`<?xml version="1.0" standalone="yes"?>
<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel><title>sparkleapp</title>
<item><title>%s</title><sparkle:version>%s</sparkle:version><sparkle:shortVersionString>%s</sparkle:shortVersionString>
<enclosure url="http://orig/%s" length="100" type="application/octet-stream" sparkle:edSignature="SIG=="/></item></channel></rss>`, sv, sv, sv, zip))
	}

	versions := []struct {
		version, channel, platform, sparkleVer, changelog string
		publish, critical                                 bool
	}{
		{"0.0.1", "nightly", "macos", "1", "Initial release", true, false},
		{"0.0.2", "nightly", "macos", "2", "Security fix critical", true, true},
		{"0.0.3", "nightly", "macos", "3", "WIP not ready", false, false},
		{"0.0.4", "stable", "macos", "4", "Stable build", true, false},
		{"0.0.5", "nightly", "macosSquirrel", "5", "Other platform build", true, false},
	}
	ids := map[string]string{}
	for _, v := range versions {
		zip := fmt.Sprintf("sparkleapp-%s.zip", v.version)
		files := []updaterFeedFile{
			{name: "appcast." + v.channel + ".xml", content: appcast(zip, v.sparkleVer)},
			{name: zip, content: []byte("fake zip payload")},
		}
		payload := fmt.Sprintf(`{"app_name":"sparkleapp","version":"%s","channel":"%s","publish":%v,"critical":%v,"platform":"%s","arch":"universalArch","updater":"sparkle","changelog":"%s"}`,
			v.version, v.channel, v.publish, v.critical, v.platform, v.changelog)
		w := doUpdaterRequest(t, router, "/upload", payload, files)
		require.Equal(t, http.StatusOK, w.Code, "upload %s: %s", v.version, w.Body.String())
		var resp map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		id, _ := resp["uploadResult.Uploaded"].(string)
		require.NotEmpty(t, id, "no upload id for %s", v.version)
		ids[v.version] = id
	}

	nightlyMacURL := fmt.Sprintf("%s/sparkle/admin/sparkleapp/macos/universalArch/appcast.nightly.xml", s3Endpoint)

	t.Run("nightly_macos_feed", func(t *testing.T) {
		items := parseAppcastItems(t, checkFileContent(t, nightlyMacURL))
		require.Contains(t, items, "1", "published v0.0.1 must be in feed")
		require.Contains(t, items, "2", "published v0.0.2 must be in feed")
		require.NotContains(t, items, "3", "unpublished v0.0.3 must be excluded")
		require.NotContains(t, items, "5", "macosSquirrel v0.0.5 must not leak into macos feed")
		assert.Nil(t, items["1"].SelectElement("sparkle:criticalUpdate"), "non-critical v0.0.1 must have no criticalUpdate")
		assert.NotNil(t, items["2"].SelectElement("sparkle:criticalUpdate"), "critical v0.0.2 must carry criticalUpdate")
	})

	t.Run("changelog_rendered", func(t *testing.T) {
		feed := checkFileContent(t, nightlyMacURL)
		assert.Contains(t, feed, "Initial release")
		assert.Contains(t, feed, "Security fix critical")
	})

	t.Run("channel_and_platform_isolation", func(t *testing.T) {
		stable := parseAppcastItems(t, checkFileContent(t, fmt.Sprintf("%s/sparkle/admin/sparkleapp/macos/universalArch/appcast.stable.xml", s3Endpoint)))
		require.Contains(t, stable, "4")
		require.NotContains(t, stable, "1", "nightly build must not appear in stable feed")

		other := parseAppcastItems(t, checkFileContent(t, fmt.Sprintf("%s/sparkle/admin/sparkleapp/macosSquirrel/universalArch/appcast.nightly.xml", s3Endpoint)))
		require.Contains(t, other, "5")
		require.NotContains(t, other, "1", "macos build must not appear in macosSquirrel feed")
		require.NotContains(t, other, "2")
	})

	toggle := func(version, channel, platform string, publish bool) {
		payload := fmt.Sprintf(`{"id":"%s","app_name":"sparkleapp","version":"%s","channel":"%s","publish":%v,"platform":"%s","arch":"universalArch"}`,
			ids[version], version, channel, publish, platform)
		w := doUpdaterRequest(t, router, "/apps/update", payload, nil)
		require.Equal(t, http.StatusOK, w.Code, "toggle %s publish=%v: %s", version, publish, w.Body.String())
	}

	t.Run("unpublish_removes_from_feed", func(t *testing.T) {
		toggle("0.0.2", "nightly", "macos", false)
		items := parseAppcastItems(t, checkFileContent(t, nightlyMacURL))
		require.NotContains(t, items, "2", "unpublished v0.0.2 must disappear from feed")
		require.Contains(t, items, "1")
	})

	t.Run("publish_adds_to_feed", func(t *testing.T) {
		toggle("0.0.3", "nightly", "macos", true)
		items := parseAppcastItems(t, checkFileContent(t, nightlyMacURL))
		require.Contains(t, items, "3", "newly published v0.0.3 must appear in feed")
	})

	// Regression for targeted regeneration: a single version with artifacts on
	// TWO platforms. A version-level unpublish must clear it from BOTH platform
	// feeds — proving targeted regen covers every tuple the version spans, not
	// just the one in the request payload.
	t.Run("multiplatform_version_unpublish_clears_all_feeds", func(t *testing.T) {
		sqURL := fmt.Sprintf("%s/sparkle/admin/sparkleapp/macosSquirrel/universalArch/appcast.nightly.xml", s3Endpoint)

		zipMac := "sparkleapp-0.0.9.zip"
		wUp := doUpdaterRequest(t, router, "/upload",
			`{"app_name":"sparkleapp","version":"0.0.9","channel":"nightly","publish":true,"critical":false,"platform":"macos","arch":"universalArch","updater":"sparkle","changelog":"multi platform"}`,
			[]updaterFeedFile{{name: "appcast.nightly.xml", content: appcast(zipMac, "9")}, {name: zipMac, content: []byte("z")}})
		require.Equal(t, http.StatusOK, wUp.Code, wUp.Body.String())
		var upResp map[string]interface{}
		require.NoError(t, json.Unmarshal(wUp.Body.Bytes(), &upResp))
		id, _ := upResp["uploadResult.Uploaded"].(string)
		require.NotEmpty(t, id)

		// add a second platform (macosSquirrel) to the SAME version via update
		zipSq := "sparkleapp-0.0.9-sq.zip"
		wAdd := doUpdaterRequest(t, router, "/apps/update",
			fmt.Sprintf(`{"id":"%s","app_name":"sparkleapp","version":"0.0.9","channel":"nightly","publish":true,"critical":false,"platform":"macosSquirrel","arch":"universalArch","updater":"sparkle","changelog":"multi platform"}`, id),
			[]updaterFeedFile{{name: "appcast.nightly.xml", content: appcast(zipSq, "9")}, {name: zipSq, content: []byte("z")}})
		require.Equal(t, http.StatusOK, wAdd.Code, wAdd.Body.String())

		require.Contains(t, parseAppcastItems(t, checkFileContent(t, nightlyMacURL)), "9", "v0.0.9 must be in macos feed")
		require.Contains(t, parseAppcastItems(t, checkFileContent(t, sqURL)), "9", "v0.0.9 must be in macosSquirrel feed")

		// version-level unpublish (payload names only macos) must still clear BOTH
		wUnpub := doUpdaterRequest(t, router, "/apps/update",
			fmt.Sprintf(`{"id":"%s","app_name":"sparkleapp","version":"0.0.9","channel":"nightly","publish":false,"platform":"macos","arch":"universalArch"}`, id),
			nil)
		require.Equal(t, http.StatusOK, wUnpub.Code, wUnpub.Body.String())
		require.NotContains(t, parseAppcastItems(t, checkFileContent(t, nightlyMacURL)), "9", "unpublish must remove v0.0.9 from macos feed")
		require.NotContains(t, parseAppcastItems(t, checkFileContent(t, sqURL)), "9", "unpublish must remove v0.0.9 from macosSquirrel feed (all tuples)")
	})
}

type velopackFeedAsset struct {
	Version   string
	Type      string
	FileName  string
	NotesHTML string
}

type velopackFeedDoc struct {
	Assets []velopackFeedAsset
}

func parseVelopackFeed(t *testing.T, feed string) map[string]velopackFeedAsset {
	t.Helper()
	var doc velopackFeedDoc
	require.NoError(t, json.Unmarshal([]byte(feed), &doc), "feed is not valid json:\n%s", feed)
	out := map[string]velopackFeedAsset{}
	for _, a := range doc.Assets {
		if a.Type == "Full" {
			out[a.Version] = a
		}
	}
	return out
}

func TestVelopackUpdaterFlow(t *testing.T) {
	cleanupUpdaterApp(t, "velopackapp")
	defer cleanupUpdaterApp(t, "velopackapp")
	router := updaterFlowRouter()
	createUpdaterApp(t, router, "velopackapp")

	releases := func(nupkg string) []byte {
		return []byte(fmt.Sprintf(`{"Assets":[{"Type":"Full","FileName":"%s","SHA1":"a","SHA256":"b","Size":100}]}`, nupkg))
	}

	versions := []struct {
		version, channel, platform, changelog string
		publish                               bool
	}{
		{"1.0.0", "nightly", "windows", "First release", true},
		{"1.0.1", "nightly", "windows", "Second release notes", true},
		{"1.0.2", "nightly", "windows", "Unpublished wip", false},
		{"1.0.3", "stable", "windows", "Stable build", true},
		{"1.0.4", "nightly", "macos", "Mac build", true},
	}
	ids := map[string]string{}
	for _, v := range versions {
		nupkg := fmt.Sprintf("velopackapp-%s-full.nupkg", v.version)
		files := []updaterFeedFile{
			{name: "releases." + v.channel + ".json", content: releases(nupkg)},
			{name: nupkg, content: []byte("fake nupkg payload")},
		}
		payload := fmt.Sprintf(`{"app_name":"velopackapp","version":"%s","channel":"%s","publish":%v,"critical":false,"platform":"%s","arch":"universalArch","updater":"velopack","changelog":"%s"}`,
			v.version, v.channel, v.publish, v.platform, v.changelog)
		w := doUpdaterRequest(t, router, "/upload", payload, files)
		require.Equal(t, http.StatusOK, w.Code, "upload %s: %s", v.version, w.Body.String())
		var resp map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		id, _ := resp["uploadResult.Uploaded"].(string)
		require.NotEmpty(t, id, "no upload id for %s", v.version)
		ids[v.version] = id
	}

	nightlyWinURL := fmt.Sprintf("%s/velopack/admin/velopackapp/windows/universalArch/releases.nightly.json", s3Endpoint)

	t.Run("nightly_windows_feed", func(t *testing.T) {
		assets := parseVelopackFeed(t, checkFileContent(t, nightlyWinURL))
		require.Contains(t, assets, "1.0.0", "published 1.0.0 must be in feed")
		require.Contains(t, assets, "1.0.1", "published 1.0.1 must be in feed")
		require.NotContains(t, assets, "1.0.2", "unpublished 1.0.2 must be excluded")
		require.NotContains(t, assets, "1.0.4", "macos 1.0.4 must not leak into windows feed")
		assert.Contains(t, assets["1.0.1"].NotesHTML, "Second release notes", "changelog must render into NotesHTML")
	})

	t.Run("channel_and_platform_isolation", func(t *testing.T) {
		stable := parseVelopackFeed(t, checkFileContent(t, fmt.Sprintf("%s/velopack/admin/velopackapp/windows/universalArch/releases.stable.json", s3Endpoint)))
		require.Contains(t, stable, "1.0.3")
		require.NotContains(t, stable, "1.0.0", "nightly build must not appear in stable feed")

		mac := parseVelopackFeed(t, checkFileContent(t, fmt.Sprintf("%s/velopack/admin/velopackapp/macos/universalArch/releases.nightly.json", s3Endpoint)))
		require.Contains(t, mac, "1.0.4")
		require.NotContains(t, mac, "1.0.0", "windows build must not appear in macos feed")
	})

	toggle := func(version, channel, platform string, publish bool) {
		payload := fmt.Sprintf(`{"id":"%s","app_name":"velopackapp","version":"%s","channel":"%s","publish":%v,"platform":"%s","arch":"universalArch"}`,
			ids[version], version, channel, publish, platform)
		w := doUpdaterRequest(t, router, "/apps/update", payload, nil)
		require.Equal(t, http.StatusOK, w.Code, "toggle %s publish=%v: %s", version, publish, w.Body.String())
	}

	t.Run("unpublish_removes_from_feed", func(t *testing.T) {
		toggle("1.0.0", "nightly", "windows", false)
		assets := parseVelopackFeed(t, checkFileContent(t, nightlyWinURL))
		require.NotContains(t, assets, "1.0.0", "unpublished 1.0.0 must disappear from feed")
		require.Contains(t, assets, "1.0.1")
	})

	t.Run("publish_adds_to_feed", func(t *testing.T) {
		toggle("1.0.2", "nightly", "windows", true)
		assets := parseVelopackFeed(t, checkFileContent(t, nightlyWinURL))
		require.Contains(t, assets, "1.0.2", "newly published 1.0.2 must appear in feed")
	})
}

// ============================================================================
// /apps/latest download links and the Tauri update URL (self-contained block).
// Regression for: updater-internal files (feeds, .nupkg, .blockmap, .sig, Tauri
// bundles) leaking into /apps/latest and overwriting each other by extension;
// the newest version being picked per channel instead of per platform/arch;
// staged rollouts reaching download pages; compound extensions stored as ".gz";
// and the Tauri /checkVersion url picked in random map order. Reuses channel
// nightly, platforms windows/macos/macosTauri and arch universalArch created
// earlier in the ordered suite. Cleans up its own apps.
// ============================================================================

func uploadLatestFlowVersion(t *testing.T, router *gin.Engine, appName, version, platform, updater, extra string, names ...string) string {
	t.Helper()
	files := make([]updaterFeedFile, 0, len(names))
	for _, name := range names {
		content := []byte(name)
		if name == "RELEASES" {
			content = []byte(fmt.Sprintf("AAAA %s-%s-full.nupkg 10\nBBBB %s-%s-delta.nupkg 5", appName, version, appName, version))
		}
		files = append(files, updaterFeedFile{name: name, content: content})
	}
	payload := fmt.Sprintf(`{"app_name":"%s","version":"%s","channel":"nightly","publish":true,"platform":"%s","arch":"universalArch","updater":"%s"%s}`,
		appName, version, platform, updater, extra)
	w := doUpdaterRequest(t, router, "/upload", payload, files)
	require.Equal(t, http.StatusOK, w.Code, "upload %s %s: %s", version, platform, w.Body.String())
	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	id, _ := resp["uploadResult.Uploaded"].(string)
	require.NotEmpty(t, id)
	return id
}

func latestDownloadPath(appName, query string) string {
	return fmt.Sprintf("/apps/latest?app_name=%s&channel=nightly&owner=admin&%s", appName, query)
}

func requireLatestRedirect(t *testing.T, appName, query, wantSuffix string) {
	t.Helper()
	w := serveVersionCheck(t, latestDownloadPath(appName, query), nil)
	require.Equal(t, http.StatusFound, w.Code, "%s: %s", query, w.Body.String())
	location := w.Header().Get("Location")
	require.True(t, strings.HasSuffix(location, wantSuffix), "%s redirected to %q, want suffix %q", query, location, wantSuffix)
}

func requireLatestNotFound(t *testing.T, appName, query string) {
	t.Helper()
	w := serveVersionCheck(t, latestDownloadPath(appName, query), nil)
	require.Equal(t, http.StatusNotFound, w.Code, "%s must not resolve: %s", query, w.Body.String())
}

// latestDownloadEntries returns package -> {url, version} per platform for arch universalArch.
func latestDownloadEntries(t *testing.T, appName, query string) map[string]map[string]map[string]string {
	t.Helper()
	w := serveVersionCheck(t, latestDownloadPath(appName, query), nil)
	require.Equal(t, http.StatusOK, w.Code, "%s: %s", query, w.Body.String())
	var body map[string]map[string]map[string]map[string]map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	out := map[string]map[string]map[string]string{}
	for platform, archs := range body["nightly"] {
		out[platform] = archs["universalArch"]
	}
	return out
}

func requireLatestPackages(t *testing.T, entries map[string]map[string]string, version string, packages ...string) {
	t.Helper()
	got := make([]string, 0, len(entries))
	for pkg, entry := range entries {
		got = append(got, pkg)
		require.Equal(t, version, entry["version"], "package %s version", pkg)
	}
	require.ElementsMatch(t, packages, got, "entries: %v", entries)
}

func TestAppsLatestDownloadFlow(t *testing.T) {
	const app = "latestdlapp"
	cleanupUpdaterApp(t, app)
	defer cleanupUpdaterApp(t, app)
	router := updaterFlowRouter()
	createUpdaterApp(t, router, app)

	uploadLatestFlowVersion(t, router, app, "1.0.1", "windows", "squirrel_windows", "",
		"RELEASES", app+"-1.0.1-full.nupkg", app+"-1.0.1-delta.nupkg", "Setup.exe")
	uploadLatestFlowVersion(t, router, app, "1.0.1", "macos", "electron-builder", "",
		"latest-mac.yml", app+"-1.0.1-mac.zip", app+"-1.0.1-mac.zip.blockmap", app+"-1.0.1.dmg")

	t.Run("installers_only", func(t *testing.T) {
		requireLatestRedirect(t, app, "platform=windows&arch=universalArch", "/Setup.exe")
		requireLatestPackages(t, latestDownloadEntries(t, app, "platform=macos&arch=universalArch")["macos"], "1.0.1", "dmg", "zip")

		requireLatestNotFound(t, app, "platform=windows&arch=universalArch&package=nupkg")
		requireLatestNotFound(t, app, "platform=windows&arch=universalArch&package=no-extension")
		requireLatestNotFound(t, app, "platform=macos&arch=universalArch&package=yml")
		requireLatestNotFound(t, app, "platform=macos&arch=universalArch&package=blockmap")
	})

	t.Run("platform_missing_from_newest_release", func(t *testing.T) {
		uploadLatestFlowVersion(t, router, app, "1.0.2", "windows", "manual", "", app+"-1.0.2.exe")

		requireLatestRedirect(t, app, "platform=windows&arch=universalArch", app+"-1.0.2.exe")
		requireLatestRedirect(t, app, "platform=macos&arch=universalArch&package=dmg", app+"-1.0.1.dmg")

		all := latestDownloadEntries(t, app, "")
		requireLatestPackages(t, all["windows"], "1.0.2", "exe")
		requireLatestPackages(t, all["macos"], "1.0.1", "dmg", "zip")
	})

	t.Run("compound_extension_and_package_fallback", func(t *testing.T) {
		uploadLatestFlowVersion(t, router, app, "1.0.3", "macos", "manual", "", app+"-1.0.3-arm64.tar.gz")

		all := latestDownloadEntries(t, app, "")
		requireLatestPackages(t, all["macos"], "1.0.3", "tar.gz")
		require.True(t, strings.HasSuffix(all["macos"]["tar.gz"]["url"], app+"-1.0.3.tar.gz"), "stored as %s", all["macos"]["tar.gz"]["url"])
		requireLatestPackages(t, all["windows"], "1.0.2", "exe")

		requireLatestRedirect(t, app, "platform=macos&arch=universalArch", app+"-1.0.3.tar.gz")
		requireLatestRedirect(t, app, "platform=macos&arch=universalArch&package=tar.gz", app+"-1.0.3.tar.gz")
		requireLatestRedirect(t, app, "platform=macos&arch=universalArch&package=dmg", app+"-1.0.1.dmg")
		requireLatestRedirect(t, app, "platform=macos&arch=universalArch&package=zip", app+"-1.0.1-mac.zip")
		requireLatestNotFound(t, app, "platform=macos&arch=universalArch&package=gz")
	})

	t.Run("staged_rollout_skipped_until_full", func(t *testing.T) {
		id := uploadLatestFlowVersion(t, router, app, "1.0.4", "macos", "manual", `,"rollout":10`, app+"-1.0.4.dmg")

		requireLatestRedirect(t, app, "platform=macos&arch=universalArch&package=dmg", app+"-1.0.1.dmg")
		requireLatestRedirect(t, app, "platform=macos&arch=universalArch", app+"-1.0.3.tar.gz")
		requireLatestPackages(t, latestDownloadEntries(t, app, "")["macos"], "1.0.3", "tar.gz")

		w := doUpdaterRequest(t, router, "/apps/update",
			fmt.Sprintf(`{"id":"%s","app_name":"%s","version":"1.0.4","channel":"nightly","publish":true,"platform":"macos","arch":"universalArch","rollout":100}`, id, app), nil)
		require.Equal(t, http.StatusOK, w.Code, "rollout to 100: %s", w.Body.String())

		requireLatestRedirect(t, app, "platform=macos&arch=universalArch&package=dmg", app+"-1.0.4.dmg")
		requireLatestRedirect(t, app, "platform=macos&arch=universalArch", app+"-1.0.4.dmg")
		requireLatestPackages(t, latestDownloadEntries(t, app, "")["macos"], "1.0.4", "dmg")
	})
}

func TestTauriUpdateURLFlow(t *testing.T) {
	const app = "tauriurlapp"
	const signature = "dGF1cmktYnVuZGxlLXNpZ25hdHVyZQ=="
	cleanupUpdaterApp(t, app)
	defer cleanupUpdaterApp(t, app)
	router := updaterFlowRouter()
	createUpdaterApp(t, router, app)

	uploadLatestFlowVersion(t, router, app, "1.0.1", "macosTauri", "tauri", fmt.Sprintf(`,"signature":"%s"`, signature),
		app+".app.tar.gz", app+".app.tar.gz.sig", app+"_1.0.1_aarch64.dmg")

	// Every request uses another client version, so each one misses the response cache
	// and exercises the url pick again instead of replaying the first answer.
	t.Run("checkversion_returns_bundle_every_time", func(t *testing.T) {
		for i := 0; i < 25; i++ {
			path := fmt.Sprintf("/checkVersion?app_name=%s&version=0.0.0.%d&channel=nightly&platform=macosTauri&arch=universalArch&owner=admin&updater=tauri", app, i)
			w := serveVersionCheck(t, path, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var resp map[string]interface{}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			url, _ := resp["url"].(string)
			require.True(t, strings.HasSuffix(url, app+"-1.0.1.app.tar.gz"), "request %d got url %q", i, url)
			require.Equal(t, signature, resp["signature"])
			require.Equal(t, "1.0.1", resp["version"])
		}
	})

	t.Run("apps_latest_returns_installer", func(t *testing.T) {
		requireLatestRedirect(t, app, "platform=macosTauri&arch=universalArch", app+"-1.0.1.dmg")
		requireLatestNotFound(t, app, "platform=macosTauri&arch=universalArch&package=app.tar.gz")
		requireLatestNotFound(t, app, "platform=macosTauri&arch=universalArch&package=sig")
	})
}

func storageObjectStatus(t *testing.T, url string) int {
	t.Helper()
	if viper.GetString("STORAGE_DRIVER") == "gcp" {
		url = fmt.Sprintf("%s?nocache=%d", url, time.Now().UnixNano())
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(url)
	require.NoError(t, err)
	resp.Body.Close()
	return resp.StatusCode
}

func storedVersionPackages(t *testing.T, appName, version string) []string {
	t.Helper()
	ctx := context.Background()
	var meta struct {
		ID primitive.ObjectID `bson:"_id"`
	}
	require.NoError(t, mongoDatabase.Collection("apps_meta").FindOne(ctx, bson.M{"app_name": appName, "owner": "admin"}).Decode(&meta))
	var doc model.SpecificApp
	err := mongoDatabase.Collection("apps").FindOne(ctx, bson.M{"app_id": meta.ID, "version": version}).Decode(&doc)
	if err == mongo.ErrNoDocuments {
		return nil
	}
	require.NoError(t, err)
	packages := make([]string, 0, len(doc.Artifacts))
	for _, artifact := range doc.Artifacts {
		packages = append(packages, artifact.Package)
	}
	return packages
}

// Regression for the non-atomic multipart /upload: every file used to be written to
// storage before the duplicate check, so a rejected request overwrote stored files and
// left a partially recorded version (e.g. an electron-builder macOS build with two
// .blockmap files lost its latest-mac.yml). Conflicts must now be caught before any write.
func TestUploadRejectsBeforeWriting(t *testing.T) {
	const app = "uploadatomicapp"
	cleanupUpdaterApp(t, app)
	defer cleanupUpdaterApp(t, app)
	router := updaterFlowRouter()
	createUpdaterApp(t, router, app)
	defaultLayoutURL := func(version, ext string) string {
		return fmt.Sprintf("%s/%s-admin/nightly/macos/universalArch/%s-%s%s", s3Endpoint, app, app, version, ext)
	}

	var electronVersionID string
	t.Run("electron_builder_macos_with_both_blockmaps", func(t *testing.T) {
		electronVersionID = uploadLatestFlowVersion(t, router, app, "1.0.1", "macos", "electron-builder", "",
			"latest-mac.yml", app+"-1.0.1-mac.zip", app+"-1.0.1-mac.zip.blockmap", app+"-1.0.1.dmg", app+"-1.0.1.dmg.blockmap")
		require.ElementsMatch(t, []string{".yml", ".zip", ".blockmap", ".dmg", ".blockmap"}, storedVersionPackages(t, app, "1.0.1"))

		w := serveVersionCheck(t, fmt.Sprintf("/checkVersion?app_name=%s&version=0.0.0.1&channel=nightly&platform=macos&arch=universalArch&owner=admin&updater=electron-builder", app), nil)
		require.Equal(t, http.StatusFound, w.Code, w.Body.String())
		require.True(t, strings.HasSuffix(w.Header().Get("Location"), "/latest-mac.yml"), "redirected to %q", w.Header().Get("Location"))
	})

	t.Run("colliding_files_in_one_request_write_nothing", func(t *testing.T) {
		w := doUpdaterRequest(t, router, "/upload",
			fmt.Sprintf(`{"app_name":"%s","version":"1.0.2","channel":"nightly","publish":true,"platform":"macos","arch":"universalArch","updater":"manual"}`, app),
			[]updaterFeedFile{{name: "first.zip", content: []byte("first")}, {name: "second.dmg", content: []byte("dmg")}, {name: "third.zip", content: []byte("third")}})
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		var resp map[string]string
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.Contains(t, resp["error"], "first.zip")
		require.Contains(t, resp["error"], "third.zip")

		require.Nil(t, storedVersionPackages(t, app, "1.0.2"), "rejected request must not record a version")
		require.NotEqual(t, http.StatusOK, storageObjectStatus(t, defaultLayoutURL("1.0.2", ".zip")), "rejected request must not write to storage")
		require.NotEqual(t, http.StatusOK, storageObjectStatus(t, defaultLayoutURL("1.0.2", ".dmg")), "rejected request must not write to storage")
	})

	t.Run("stored_conflict_keeps_existing_file_and_version", func(t *testing.T) {
		uploadLatestFlowVersion(t, router, app, "1.0.3", "macos", "manual", "", app+"-1.0.3.dmg")
		original := checkFileContent(t, defaultLayoutURL("1.0.3", ".dmg"))
		require.Equal(t, app+"-1.0.3.dmg", original)

		w := doUpdaterRequest(t, router, "/upload",
			fmt.Sprintf(`{"app_name":"%s","version":"1.0.3","channel":"nightly","publish":true,"platform":"macos","arch":"universalArch","updater":"manual"}`, app),
			[]updaterFeedFile{{name: "retry.zip", content: []byte("new zip")}, {name: "retry.dmg", content: []byte("replaced")}})
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		require.JSONEq(t, `{"error":"app with this name, version, platform, architecture and extension already exists"}`, w.Body.String())

		require.Equal(t, original, checkFileContent(t, defaultLayoutURL("1.0.3", ".dmg")), "stored file must not be overwritten")
		require.Equal(t, []string{".dmg"}, storedVersionPackages(t, app, "1.0.3"), "no artifact of the rejected request may be recorded")
		require.NotEqual(t, http.StatusOK, storageObjectStatus(t, defaultLayoutURL("1.0.3", ".zip")))
	})

	// /apps/update used to overwrite the stored object and then skip the artifact as a
	// duplicate, leaving hashes (and TUF targets) describing the old bytes.
	t.Run("apps_update_rejects_stored_file", func(t *testing.T) {
		require.NotEmpty(t, electronVersionID)
		dmgURL := fmt.Sprintf("%s/electron-builder/%s-admin/1.0.1/nightly/macos/universalArch/%s-1.0.1.dmg", s3Endpoint, app, app)
		original := checkFileContent(t, dmgURL)
		update := func(extra string, files ...updaterFeedFile) *httptest.ResponseRecorder {
			return doUpdaterRequest(t, router, "/apps/update",
				fmt.Sprintf(`{"id":"%s","app_name":"%s","version":"1.0.1","publish":true,"platform":"macos","arch":"universalArch","updater":"electron-builder"%s}`, electronVersionID, app, extra),
				files)
		}

		w := update(`,"channel":"nightly"`, updaterFeedFile{name: "latest-mac.yml", content: []byte("version: 1.0.1")}, updaterFeedFile{name: app + "-1.0.1.dmg", content: []byte("replaced")})
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		require.JSONEq(t, `{"error":"app with this name, version, platform, architecture and extension already exists"}`, w.Body.String())
		require.Equal(t, original, checkFileContent(t, dmgURL), "stored file must not be overwritten")

		w = update(`,"channel":"stable"`, updaterFeedFile{name: "latest-mac.yml", content: []byte("version: 1.0.1")}, updaterFeedFile{name: app + "-1.0.1.pkg", content: []byte("pkg")})
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), "cannot be changed")

		// An omitted channel keeps the version's own, and the feed may be re-sent with a new file.
		w = update("", updaterFeedFile{name: "latest-mac.yml", content: []byte("version: 1.0.1")}, updaterFeedFile{name: app + "-1.0.1.pkg", content: []byte("pkg")})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Contains(t, storedVersionPackages(t, app, "1.0.1"), ".pkg")
		require.Equal(t, original, checkFileContent(t, dmgURL))
	})

	// .nupkg, .delta and .blockmap may repeat within a platform/arch, but the default
	// layout stores every one of them as {app}-{version}{ext}: a second file used to
	// overwrite the first and add a second artifact with the same link.
	t.Run("repeatable_extension_same_key_rejected", func(t *testing.T) {
		upload := func(name, content string) *httptest.ResponseRecorder {
			return doUpdaterRequest(t, router, "/upload",
				fmt.Sprintf(`{"app_name":"%s","version":"1.0.4","channel":"nightly","publish":true,"platform":"macos","arch":"universalArch","updater":"manual"}`, app),
				[]updaterFeedFile{{name: name, content: []byte(content)}})
		}
		w := upload("first.blockmap", "first")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		w = upload("second.blockmap", "second")
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		require.Equal(t, "first", checkFileContent(t, defaultLayoutURL("1.0.4", ".blockmap")), "stored file must not be overwritten")
		require.Equal(t, []string{".blockmap"}, storedVersionPackages(t, app, "1.0.4"))
	})

	t.Run("apps_update_rejects_same_repeatable_file", func(t *testing.T) {
		name := app + "-1.0.1-mac.zip.blockmap"
		w := doUpdaterRequest(t, router, "/apps/update",
			fmt.Sprintf(`{"id":"%s","app_name":"%s","version":"1.0.1","channel":"nightly","publish":true,"platform":"macos","arch":"universalArch","updater":"electron-builder"}`, electronVersionID, app),
			[]updaterFeedFile{{name: "latest-mac.yml", content: []byte("version: 1.0.1")}, {name: name, content: []byte("replaced")}})
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		blockmapURL := fmt.Sprintf("%s/electron-builder/%s-admin/1.0.1/nightly/macos/universalArch/%s", s3Endpoint, app, name)
		require.Equal(t, name, checkFileContent(t, blockmapURL), "stored file must not be overwritten")
	})

	// The channel is part of the storage key; an update that omits it must still place
	// files in the version's channel folder, so a re-sent file meets its stored key.
	t.Run("apps_update_without_channel_uses_version_channel", func(t *testing.T) {
		name := app + "-1.0.1-mac.zip.blockmap"
		w := doUpdaterRequest(t, router, "/apps/update",
			fmt.Sprintf(`{"id":"%s","app_name":"%s","version":"1.0.1","publish":true,"platform":"macos","arch":"universalArch","updater":"electron-builder"}`, electronVersionID, app),
			[]updaterFeedFile{{name: "latest-mac.yml", content: []byte("version: 1.0.1")}, {name: name, content: []byte("replaced")}})
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

		var doc model.SpecificApp
		id, err := primitive.ObjectIDFromHex(electronVersionID)
		require.NoError(t, err)
		require.NoError(t, mongoDatabase.Collection("apps").FindOne(context.Background(), bson.M{"_id": id}).Decode(&doc))
		for _, artifact := range doc.Artifacts {
			require.Contains(t, artifact.Link, "/1.0.1/nightly/macos/", "artifact stored outside the version's channel folder")
		}
	})

	// A concurrent request passes the pre-write check before either is recorded; the
	// append itself must still refuse a second artifact with the same link.
	t.Run("repository_refuses_same_link_twice", func(t *testing.T) {
		ctxQuery := map[string]interface{}{
			"app_name": app, "version": "1.0.4", "channel": "nightly", "platform": "macos", "arch": "universalArch",
			"signature": "", "changelog": "", "publish": "true",
		}
		link := defaultLayoutURL("1.0.4", ".blockmap")
		ctx := utils.WithPrincipal(context.Background(), utils.Principal{Type: utils.PrincipalAdmin, Username: "admin"})
		_, err := appDB.Upload(ctxQuery, link, ".blockmap", "admin", ctx, redisClient, viper.GetViper(), false)
		require.Error(t, err)
		require.Contains(t, err.Error(), "already exists")

		_, err = appDB.Upload(ctxQuery, defaultLayoutURL("1.0.4", "-other.blockmap"), ".blockmap", "admin", ctx, redisClient, viper.GetViper(), false)
		require.NoError(t, err, "a different link of a repeatable extension may still be added")
		require.Equal(t, []string{".blockmap", ".blockmap"}, storedVersionPackages(t, app, "1.0.4"))
	})
}

// Channel, platform and arch names are unique only per owner. The "required" checks
// stay instance-wide by design, but a name lookup must only see the caller's own
// entities: another admin's channel used to pass validation (and the upload then wrote
// to storage before failing), and /checkVersion resolved the updaters of whichever
// admin's platform with that name came first.
func TestEntityLookupsAreOwnerScoped(t *testing.T) {
	const app = "ownerscopeapp"
	const platform = "ownerscopedplatform"
	ctx := context.Background()
	cleanupMeta := func() {
		_, err := mongoDatabase.Collection("apps_meta").DeleteMany(ctx, bson.M{"$or": bson.A{
			bson.M{"channel_name": "secondonlychannel"},
			bson.M{"platform_name": bson.M{"$in": bson.A{"secondonlyplatform", platform}}},
			bson.M{"arch_id": "secondonlyarch"},
		}})
		require.NoError(t, err)
	}
	cleanupUpdaterApp(t, app)
	cleanupMeta()
	defer cleanupMeta()
	defer cleanupUpdaterApp(t, app)

	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	metaRouter := gin.Default()
	metaRouter.Use(utils.AuthMiddleware(mongoDatabase))
	metaRouter.POST("/channel/create", func(c *gin.Context) { h.CreateChannel(c) })
	metaRouter.POST("/platform/create", func(c *gin.Context) { h.CreatePlatform(c) })
	metaRouter.POST("/arch/create", func(c *gin.Context) { h.CreateArch(c) })
	createMeta := func(token, path, body string) {
		t.Helper()
		req, err := http.NewRequest("POST", path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		metaRouter.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, "%s %s: %s", path, body, w.Body.String())
	}

	// The second admin's platform is created first, so an owner-less lookup finds it first.
	createMeta(authTokenSecondUser, "/channel/create", `{"channel":"secondonlychannel"}`)
	createMeta(authTokenSecondUser, "/platform/create", `{"platform":"secondonlyplatform"}`)
	createMeta(authTokenSecondUser, "/arch/create", `{"arch":"secondonlyarch"}`)
	createMeta(authTokenSecondUser, "/platform/create", `{"platform":"`+platform+`","updaters":[{"type":"manual","default":true}]}`)
	createMeta(authToken, "/platform/create", `{"platform":"`+platform+`","updaters":[{"type":"manual","default":false},{"type":"tauri","default":true}]}`)

	router := updaterFlowRouter()
	createUpdaterApp(t, router, app)

	t.Run("another_admins_entities_are_unknown", func(t *testing.T) {
		cases := []struct{ channel, platform, arch, wantError string }{
			{"secondonlychannel", "macos", "universalArch", "Channel does not exist"},
			{"nightly", "secondonlyplatform", "universalArch", "Platform does not exist"},
			{"nightly", "macos", "secondonlyarch", "Arch does not exist"},
		}
		for _, tc := range cases {
			w := doUpdaterRequest(t, router, "/upload",
				fmt.Sprintf(`{"app_name":"%s","version":"1.0.0","channel":"%s","publish":true,"platform":"%s","arch":"%s","updater":"manual"}`, app, tc.channel, tc.platform, tc.arch),
				[]updaterFeedFile{{name: "build.dmg", content: []byte("dmg")}})
			require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), tc.wantError)
			url := fmt.Sprintf("%s/%s-admin/%s/%s/%s/%s-1.0.0.dmg", s3Endpoint, app, tc.channel, tc.platform, tc.arch, app)
			require.NotEqual(t, http.StatusOK, storageObjectStatus(t, url), "rejected upload must not write to storage")
		}
		require.Nil(t, storedVersionPackages(t, app, "1.0.0"))
	})

	t.Run("checkversion_uses_own_platform_updaters", func(t *testing.T) {
		uploadLatestFlowVersion(t, router, app, "1.0.1", platform, "tauri", `,"signature":"c2ln"`, app+".app.tar.gz")
		w := serveVersionCheck(t, fmt.Sprintf("/checkVersion?app_name=%s&version=0.0.1&channel=nightly&platform=%s&arch=universalArch&owner=admin", app, platform), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var resp map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.Equal(t, "1.0.1", resp["version"], "default updater must be the caller's tauri, got %s", w.Body.String())
		require.NotContains(t, resp, "update_available")
	})
}

// ============================================================================
// Presigned upload flow (self-contained block).
// init -> direct PUT to storage -> complete, against the real configured storage.
// Pins the contract TUF publish relies on: client-declared hashes are stored
// with hashes_verified=false, feed files hashed by faynoSync with true.
// Reuses channels (nightly), platforms (windows/universalPlatform) and arch
// (universalArch) created earlier in the ordered suite.
// ============================================================================

type presignedInitResponse struct {
	UploadID string `json:"upload_id"`
	Files    []struct {
		Name    string            `json:"name"`
		Method  string            `json:"method"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	} `json:"files"`
}

func presignedManifest(files []updaterFeedFile) string {
	entries := make([]map[string]interface{}, 0, len(files))
	for _, f := range files {
		md := md5.Sum(f.content)
		s256 := sha256.Sum256(f.content)
		s512 := sha512.Sum512(f.content)
		entries = append(entries, map[string]interface{}{
			"name":   f.name,
			"md5":    hex.EncodeToString(md[:]),
			"sha256": hex.EncodeToString(s256[:]),
			"sha512": hex.EncodeToString(s512[:]),
			"length": len(f.content),
		})
	}
	raw, _ := json.Marshal(entries)
	return string(raw)
}

func doPresignedInit(t *testing.T, router *gin.Engine, token, payload, manifest string, inline []updaterFeedFile) *httptest.ResponseRecorder {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	for _, f := range inline {
		part, err := writer.CreateFormFile("file", f.name)
		require.NoError(t, err)
		_, err = part.Write(f.content)
		require.NoError(t, err)
	}
	require.NoError(t, writer.WriteField("data", payload))
	if manifest != "" {
		require.NoError(t, writer.WriteField("files", manifest))
	}
	require.NoError(t, writer.Close())
	req, err := http.NewRequest("POST", "/upload/init", body)
	require.NoError(t, err)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func doPresignedComplete(t *testing.T, router *gin.Engine, token, uploadID string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest("POST", "/upload/complete", strings.NewReader(fmt.Sprintf(`{"upload_id":"%s"}`, uploadID)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// presignedMD5OnlyManifest declares only what init requires: sha256/sha512 are needed
// solely for TUF, and the length is taken from storage.
func presignedMD5OnlyManifest(files []updaterFeedFile) string {
	entries := make([]map[string]interface{}, 0, len(files))
	for _, f := range files {
		md := md5.Sum(f.content)
		entries = append(entries, map[string]interface{}{"name": f.name, "md5": hex.EncodeToString(md[:])})
	}
	raw, _ := json.Marshal(entries)
	return string(raw)
}

func presignedInitOK(t *testing.T, router *gin.Engine, payload string, presigned, inline []updaterFeedFile) presignedInitResponse {
	t.Helper()
	return presignedInitWithManifest(t, router, payload, presignedManifest(presigned), len(presigned), inline)
}

func presignedInitWithManifest(t *testing.T, router *gin.Engine, payload, manifest string, files int, inline []updaterFeedFile) presignedInitResponse {
	t.Helper()
	w := doPresignedInit(t, router, authToken, payload, manifest, inline)
	require.Equal(t, http.StatusOK, w.Code, "init: %s", w.Body.String())
	var resp presignedInitResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.UploadID, 32)
	require.Len(t, resp.Files, files)
	return resp
}

// putPresigned sends the bytes straight to storage, the way the CLI or curl would.
func putPresigned(t *testing.T, upload presignedInitResponse, name string, content []byte) (int, string) {
	t.Helper()
	for _, f := range upload.Files {
		if f.Name != name {
			continue
		}
		require.Equal(t, http.MethodPut, f.Method)
		req, err := http.NewRequest(http.MethodPut, f.URL, bytes.NewReader(content))
		require.NoError(t, err)
		for k, v := range f.Headers {
			req.Header.Set(k, v)
		}
		req.ContentLength = int64(len(content))
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(respBody)
	}
	t.Fatalf("file %s is not in the init response", name)
	return 0, ""
}

func pendingUploadKeys(t *testing.T, uploadID string) []string {
	t.Helper()
	var doc struct {
		Files []struct {
			PendingKey string `bson:"pending_key"`
		} `bson:"files"`
	}
	require.NoError(t, mongoDatabase.Collection("pending_uploads").FindOne(context.Background(), bson.M{"_id": uploadID}).Decode(&doc))
	keys := make([]string, 0, len(doc.Files))
	for _, f := range doc.Files {
		keys = append(keys, f.PendingKey)
	}
	return keys
}

func uploadedVersion(t *testing.T, w *httptest.ResponseRecorder) model.SpecificApp {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code, "complete: %s", w.Body.String())
	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	id, _ := resp["uploadResult.Uploaded"].(string)
	objectID, err := primitive.ObjectIDFromHex(id)
	require.NoError(t, err, "no upload id in %s", w.Body.String())
	var doc model.SpecificApp
	require.NoError(t, mongoDatabase.Collection("apps").FindOne(context.Background(), bson.M{"_id": objectID}).Decode(&doc))
	return doc
}

func artifactByLinkSuffix(t *testing.T, doc model.SpecificApp, suffix string) model.Artifact {
	t.Helper()
	for _, a := range doc.Artifacts {
		if strings.HasSuffix(a.Link, suffix) {
			return a
		}
	}
	t.Fatalf("no artifact with link suffix %s in %+v", suffix, doc.Artifacts)
	return model.Artifact{}
}

func TestPresignedUploadFlow(t *testing.T) {
	storageClient, err := utils.NewStorageFactory(viper.GetViper()).CreateStorageClient()
	require.NoError(t, err)
	uploader, ok := storageClient.(storage.PresignedUploader)
	if !ok {
		t.Skipf("storage driver %q does not support presigned uploads", viper.GetString("STORAGE_DRIVER"))
	}

	cleanupUpdaterApp(t, "presignedapp")
	cleanupUpdaterApp(t, "presignedprivate")
	defer cleanupUpdaterApp(t, "presignedapp")
	defer cleanupUpdaterApp(t, "presignedprivate")
	router := updaterFlowRouter()
	createUpdaterApp(t, router, "presignedapp")

	nupkgName := "presignedapp-2.0.0-full.nupkg"
	nupkg := updaterFeedFile{name: nupkgName, content: []byte(strings.Repeat("presigned nupkg payload ", 64))}
	s256 := sha256.Sum256(nupkg.content)
	s1 := fmt.Sprintf("%x", s256[:20])
	feed := updaterFeedFile{
		name:    "releases.nightly.json",
		content: []byte(fmt.Sprintf(`{"Assets":[{"Type":"Full","FileName":"%s","SHA1":"%s","SHA256":"%x","Size":%d}]}`, nupkgName, s1, s256, len(nupkg.content))),
	}
	payload := `{"app_name":"presignedapp","version":"2.0.0","channel":"nightly","publish":true,"critical":false,"platform":"windows","arch":"universalArch","updater":"velopack","changelog":"presigned release"}`

	t.Run("init_rejects_before_any_transfer", func(t *testing.T) {
		cases := []struct {
			name     string
			manifest string
			inline   []updaterFeedFile
			want     int
		}{
			{"missing_manifest", "", []updaterFeedFile{feed}, http.StatusBadRequest},
			{"feed_must_be_inline", presignedManifest([]updaterFeedFile{nupkg, feed}), nil, http.StatusBadRequest},
			{"package_must_not_be_inline", presignedManifest([]updaterFeedFile{nupkg}), []updaterFeedFile{feed, {name: "extra.exe", content: []byte("x")}}, http.StatusBadRequest},
			{"updater_rules_apply", presignedManifest([]updaterFeedFile{{name: "presignedapp-2.0.0.exe", content: []byte("x")}}), []updaterFeedFile{feed}, http.StatusBadRequest},
			{"path_in_name", presignedManifest([]updaterFeedFile{{name: "../" + nupkgName, content: nupkg.content}}), []updaterFeedFile{feed}, http.StatusBadRequest},
		}
		for _, tc := range cases {
			w := doPresignedInit(t, router, authToken, payload, tc.manifest, tc.inline)
			assert.Equal(t, tc.want, w.Code, "%s: %s", tc.name, w.Body.String())
		}
	})

	upload := presignedInitOK(t, router, payload, []updaterFeedFile{nupkg}, []updaterFeedFile{feed})
	pendingKeys := pendingUploadKeys(t, upload.UploadID)
	require.Len(t, pendingKeys, 2)

	t.Run("complete_before_put_is_rejected", func(t *testing.T) {
		w := doPresignedComplete(t, router, authToken, upload.UploadID)
		require.Equal(t, http.StatusUnprocessableEntity, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "not uploaded")
	})

	t.Run("storage_rejects_tampered_bytes", func(t *testing.T) {
		tampered := append([]byte{}, nupkg.content...)
		tampered[0] ^= 0xff
		status, body := putPresigned(t, upload, nupkgName, tampered)
		require.GreaterOrEqual(t, status, 400, "tampered payload accepted: %s", body)
	})

	t.Run("other_user_cannot_complete", func(t *testing.T) {
		w := doPresignedComplete(t, router, authTokenSecondUser, upload.UploadID)
		require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	})

	status, body := putPresigned(t, upload, nupkgName, nupkg.content)
	require.Less(t, status, 300, "PUT: %s", body)

	doc := uploadedVersion(t, doPresignedComplete(t, router, authToken, upload.UploadID))

	t.Run("artifacts_carry_hash_provenance", func(t *testing.T) {
		pkg := artifactByLinkSuffix(t, doc, "/"+nupkgName)
		s512 := sha512.Sum512(nupkg.content)
		assert.False(t, pkg.HashesVerified, "client-declared hashes must wait for TUF publish verification")
		assert.Equal(t, hex.EncodeToString(s256[:]), pkg.Hashes["sha256"])
		assert.Equal(t, hex.EncodeToString(s512[:]), pkg.Hashes["sha512"])
		assert.Equal(t, int64(len(nupkg.content)), pkg.Length)
		assert.False(t, pkg.IsFeed)

		feedArtifact := artifactByLinkSuffix(t, doc, "/releases.nightly.json")
		assert.True(t, feedArtifact.IsFeed)
		assert.True(t, feedArtifact.HashesVerified, "inline feed is hashed by faynoSync itself")
	})

	t.Run("objects_moved_out_of_staging", func(t *testing.T) {
		ctx := context.Background()
		bucket := viper.GetString("S3_BUCKET_NAME")
		key := fmt.Sprintf("velopack/admin/presignedapp/windows/universalArch/%s", nupkgName)
		stat, err := uploader.StatObject(ctx, bucket, key)
		require.NoError(t, err)
		md := md5.Sum(nupkg.content)
		assert.Equal(t, int64(len(nupkg.content)), stat.Size)
		assert.Equal(t, hex.EncodeToString(md[:]), stat.MD5)
		for _, pendingKey := range pendingKeys {
			_, err := uploader.StatObject(ctx, bucket, pendingKey)
			assert.ErrorIs(t, err, storage.ErrObjectNotFound, "staged object %s must be deleted", pendingKey)
		}
		count, err := mongoDatabase.Collection("pending_uploads").CountDocuments(ctx, bson.M{"_id": upload.UploadID})
		require.NoError(t, err)
		assert.Zero(t, count)
	})

	t.Run("feed_materialized", func(t *testing.T) {
		assets := parseVelopackFeed(t, checkFileContent(t, fmt.Sprintf("%s/velopack/admin/presignedapp/windows/universalArch/releases.nightly.json", s3Endpoint)))
		require.Contains(t, assets, "2.0.0", "published presigned version must be in the feed")
	})

	t.Run("complete_is_single_use", func(t *testing.T) {
		w := doPresignedComplete(t, router, authToken, upload.UploadID)
		require.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
	})

	t.Run("init_detects_existing_artifact", func(t *testing.T) {
		w := doPresignedInit(t, router, authToken, payload, presignedManifest([]updaterFeedFile{nupkg}), []updaterFeedFile{feed})
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	})

	velopackRelease := func(version, suffix string) (updaterFeedFile, updaterFeedFile) {
		pkg := updaterFeedFile{
			name:    fmt.Sprintf("presignedapp-%s-full.nupkg", version),
			content: []byte(strings.Repeat("presigned "+version+" "+suffix+" payload ", 32)),
		}
		sum := sha256.Sum256(pkg.content)
		releases := updaterFeedFile{
			name:    "releases.nightly.json",
			content: []byte(fmt.Sprintf(`{"Assets":[{"Type":"Full","FileName":"%s","SHA1":"%x","SHA256":"%x","Size":%d}]}`, pkg.name, sum[:20], sum, len(pkg.content))),
		}
		return pkg, releases
	}
	velopackPayload := func(version, channel, platform string) string {
		return fmt.Sprintf(`{"app_name":"presignedapp","version":"%s","channel":"%s","publish":true,"critical":false,"platform":"%s","arch":"universalArch","updater":"velopack"}`, version, channel, platform)
	}
	platformID := func(name string) primitive.ObjectID {
		var meta struct {
			ID primitive.ObjectID `bson:"_id"`
		}
		require.NoError(t, mongoDatabase.Collection("apps_meta").FindOne(context.Background(), bson.M{"platform_name": name, "owner": "admin"}).Decode(&meta))
		return meta.ID
	}

	t.Run("another_platform_appends_to_the_same_version", func(t *testing.T) {
		pkg, releases := velopackRelease("2.0.0", "macos")
		macUpload := presignedInitOK(t, router, velopackPayload("2.0.0", "nightly", "macos"), []updaterFeedFile{pkg}, []updaterFeedFile{releases})
		status, body := putPresigned(t, macUpload, pkg.name, pkg.content)
		require.Less(t, status, 300, "PUT: %s", body)
		appended := uploadedVersion(t, doPresignedComplete(t, router, authToken, macUpload.UploadID))
		assert.Equal(t, doc.ID, appended.ID, "a second platform must land in the existing version")
		assert.Equal(t, platformID("macos"), artifactByLinkSuffix(t, appended, "/macos/universalArch/"+pkg.name).Platform)
		assert.Equal(t, platformID("windows"), artifactByLinkSuffix(t, appended, "/windows/universalArch/"+nupkgName).Platform)
	})

	t.Run("channel_of_a_version_is_immutable", func(t *testing.T) {
		pkg, releases := velopackRelease("2.0.0", "stable")
		releases.name = "releases.stable.json"
		w := doPresignedInit(t, router, authToken, velopackPayload("2.0.0", "stable", "macosSquirrel"), presignedManifest([]updaterFeedFile{pkg}), []updaterFeedFile{releases})
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "cannot be changed")

		w = doUpdaterRequest(t, router, "/upload", velopackPayload("2.0.0", "stable", "macosSquirrel"), []updaterFeedFile{releases, pkg})
		require.NotEqual(t, http.StatusOK, w.Code, "multipart upload must not append to a version of another channel: %s", w.Body.String())
		assert.Contains(t, w.Body.String(), "cannot be changed")
	})

	// Two platforms of a new version completed at the same time, the way parallel CI jobs
	// do: both must end up in one version document, each artifact with its own platform.
	t.Run("parallel_completes_build_one_version", func(t *testing.T) {
		platforms := []string{"windows", "macos"}
		uploads := make([]presignedInitResponse, len(platforms))
		pkgs := make([]updaterFeedFile, len(platforms))
		for i, platform := range platforms {
			pkg, releases := velopackRelease("2.1.0", platform)
			pkgs[i] = pkg
			uploads[i] = presignedInitOK(t, router, velopackPayload("2.1.0", "nightly", platform), []updaterFeedFile{pkg}, []updaterFeedFile{releases})
			status, body := putPresigned(t, uploads[i], pkg.name, pkg.content)
			require.Less(t, status, 300, "PUT %s: %s", platform, body)
		}

		codes := make([]int, len(platforms))
		bodies := make([]string, len(platforms))
		done := make(chan struct{})
		for i := range platforms {
			go func(i int) {
				defer func() { done <- struct{}{} }()
				req, _ := http.NewRequest("POST", "/upload/complete", strings.NewReader(fmt.Sprintf(`{"upload_id":"%s"}`, uploads[i].UploadID)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+authToken)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				codes[i], bodies[i] = w.Code, w.Body.String()
			}(i)
		}
		for range platforms {
			<-done
		}
		for i, platform := range platforms {
			require.Equal(t, http.StatusOK, codes[i], "complete %s: %s", platform, bodies[i])
		}

		count, err := mongoDatabase.Collection("apps").CountDocuments(context.Background(), bson.M{"app_id": doc.AppID, "version": "2.1.0"})
		require.NoError(t, err)
		require.EqualValues(t, 1, count, "concurrent uploads must not create the version twice")

		var version model.SpecificApp
		require.NoError(t, mongoDatabase.Collection("apps").FindOne(context.Background(), bson.M{"app_id": doc.AppID, "version": "2.1.0"}).Decode(&version))
		require.Len(t, version.Artifacts, 2*len(platforms), "every platform contributes a package and a feed; none may be lost")
		for i, platform := range platforms {
			pkg := artifactByLinkSuffix(t, version, "/"+platform+"/universalArch/"+pkgs[i].name)
			assert.Equal(t, platformID(platform), pkg.Platform, "artifact stored under %s must carry its own platform", platform)
		}
	})

	// Final object keys are deterministic, so an artifact recorded after init must stop
	// complete before its object is overwritten with different bytes.
	t.Run("complete_rechecks_conflict", func(t *testing.T) {
		first, firstReleases := velopackRelease("2.2.0", "first")
		second, secondReleases := velopackRelease("2.2.0", "second")
		require.Equal(t, first.name, second.name)
		firstUpload := presignedInitOK(t, router, velopackPayload("2.2.0", "nightly", "windows"), []updaterFeedFile{first}, []updaterFeedFile{firstReleases})
		secondUpload := presignedInitOK(t, router, velopackPayload("2.2.0", "nightly", "windows"), []updaterFeedFile{second}, []updaterFeedFile{secondReleases})
		status, body := putPresigned(t, firstUpload, first.name, first.content)
		require.Less(t, status, 300, "PUT first: %s", body)
		status, body = putPresigned(t, secondUpload, second.name, second.content)
		require.Less(t, status, 300, "PUT second: %s", body)

		uploadedVersion(t, doPresignedComplete(t, router, authToken, firstUpload.UploadID))
		w := doPresignedComplete(t, router, authToken, secondUpload.UploadID)
		require.Equal(t, http.StatusConflict, w.Code, w.Body.String())

		stat, err := uploader.StatObject(context.Background(), viper.GetString("S3_BUCKET_NAME"), "velopack/admin/presignedapp/windows/universalArch/"+first.name)
		require.NoError(t, err)
		md := md5.Sum(first.content)
		assert.Equal(t, hex.EncodeToString(md[:]), stat.MD5, "the recorded artifact must keep its bytes")
	})

	// A complete that fails before any artifact is recorded must stay retryable.
	t.Run("complete_releases_when_nothing_recorded", func(t *testing.T) {
		pkg, releases := velopackRelease("2.3.0", "retry")
		retryUpload := presignedInitOK(t, router, velopackPayload("2.3.0", "nightly", "windows"), []updaterFeedFile{pkg}, []updaterFeedFile{releases})
		status, body := putPresigned(t, retryUpload, pkg.name, pkg.content)
		require.Less(t, status, 300, "PUT: %s", body)

		ctx := context.Background()
		metaCollection := mongoDatabase.Collection("apps_meta")
		var arch bson.M
		require.NoError(t, metaCollection.FindOne(ctx, bson.M{"arch_id": "universalArch", "owner": "admin"}).Decode(&arch))
		_, err := metaCollection.DeleteOne(ctx, bson.M{"_id": arch["_id"]})
		require.NoError(t, err)
		restored := false
		restore := func() {
			if !restored {
				_, err := metaCollection.InsertOne(ctx, arch)
				require.NoError(t, err)
				restored = true
			}
		}
		defer restore()

		for attempt := 0; attempt < 2; attempt++ {
			w := doPresignedComplete(t, router, authToken, retryUpload.UploadID)
			require.Equal(t, http.StatusInternalServerError, w.Code, "attempt %d: %s", attempt, w.Body.String())
			assert.Contains(t, w.Body.String(), "arch not found")
		}
		var pending struct {
			State string `bson:"state"`
		}
		require.NoError(t, mongoDatabase.Collection("pending_uploads").FindOne(ctx, bson.M{"_id": retryUpload.UploadID}).Decode(&pending))
		assert.Equal(t, "pending", pending.State)

		restore()
		uploadedVersion(t, doPresignedComplete(t, router, authToken, retryUpload.UploadID))
	})

	t.Run("private_app_md5_only_manifest", func(t *testing.T) {
		w := doUpdaterRequest(t, router, "/app/create", `{"app": "presignedprivate", "private": "true"}`, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		file := updaterFeedFile{name: "presignedprivate.zip", content: []byte("private presigned payload")}
		privateInit := presignedInitWithManifest(t, router,
			`{"app_name":"presignedprivate","version":"0.0.1","channel":"nightly","publish":true,"critical":false,"platform":"universalPlatform","arch":"universalArch"}`,
			presignedMD5OnlyManifest([]updaterFeedFile{file}), 1, nil)
		_, lengthSigned := privateInit.Files[0].Headers["Content-Length"]
		assert.False(t, lengthSigned, "an undeclared length must not be signed")
		status, body := putPresigned(t, privateInit, file.name, file.content)
		require.Less(t, status, 300, "PUT: %s", body)

		privateDoc := uploadedVersion(t, doPresignedComplete(t, router, authToken, privateInit.UploadID))
		require.Len(t, privateDoc.Artifacts, 1)
		link := privateDoc.Artifacts[0].Link
		require.True(t, strings.HasPrefix(link, apiUrl+"/download?key="), "private artifact must be served through the API: %s", link)
		assert.False(t, privateDoc.Artifacts[0].HashesVerified)
		assert.Empty(t, privateDoc.Artifacts[0].Hashes, "undeclared hashes stay empty; such an artifact is not signable by TUF")
		assert.Equal(t, int64(len(file.content)), privateDoc.Artifacts[0].Length, "length must come from storage when not declared")

		key, err := url.QueryUnescape(strings.TrimPrefix(link, apiUrl+"/download?key="))
		require.NoError(t, err)
		stat, err := uploader.StatObject(context.Background(), viper.GetString("S3_BUCKET_NAME_PRIVATE"), key)
		require.NoError(t, err, "object must be in the private bucket")
		assert.Equal(t, int64(len(file.content)), stat.Size)
	})
}

// TestPresignedUploadTeamUserScope checks that a team user's allowed lists are enforced by
// multipart and presigned uploads before anything reaches storage. Self-contained: it
// creates its own apps and team user and removes them afterwards.
func TestPresignedUploadTeamUserScope(t *testing.T) {
	storageClient, err := utils.NewStorageFactory(viper.GetViper()).CreateStorageClient()
	require.NoError(t, err)
	uploader, ok := storageClient.(storage.PresignedUploader)
	if !ok {
		t.Skipf("storage driver %q does not support presigned uploads", viper.GetString("STORAGE_DRIVER"))
	}

	ctx := context.Background()
	const (
		teamUser     = "teamscopeuser"
		allowedApp   = "teamscopeapp"
		forbiddenApp = "teamscopeother"
		apiTokenName = "teamscope-token"
	)
	teamUsers := mongoDatabase.Collection("team_users")
	pendingUploads := mongoDatabase.Collection("pending_uploads")
	bucket := viper.GetString("S3_BUCKET_NAME")
	var writtenKeys []string
	cleanup := func() {
		_, _ = teamUsers.DeleteOne(ctx, bson.M{"username": teamUser})
		_, _ = mongoDatabase.Collection("api_tokens").DeleteMany(ctx, bson.M{"name": apiTokenName, "owner": "admin"})
		_, _ = pendingUploads.DeleteMany(ctx, bson.M{"username": teamUser})
		if len(writtenKeys) > 0 {
			_ = storageClient.DeleteObjects(ctx, bucket, writtenKeys)
		}
		cleanupUpdaterApp(t, allowedApp)
		cleanupUpdaterApp(t, forbiddenApp)
	}
	cleanup()
	defer cleanup()

	adminRouter := updaterFlowRouter()
	createUpdaterApp(t, adminRouter, allowedApp)
	createUpdaterApp(t, adminRouter, forbiddenApp)

	metaID := func(field, value string) string {
		var meta struct {
			ID primitive.ObjectID `bson:"_id"`
		}
		require.NoError(t, mongoDatabase.Collection("apps_meta").FindOne(ctx, bson.M{field: value, "owner": "admin"}).Decode(&meta))
		return meta.ID.Hex()
	}
	appID := metaID("app_name", allowedApp)
	channelID := metaID("channel_name", "nightly")
	platformID := metaID("platform_name", "universalPlatform")
	archID := metaID("arch_id", "universalArch")

	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router := gin.Default()
	router.POST("/login", func(c *gin.Context) { h.Login(c) })
	router.POST("/user/create", utils.AuthMiddleware(mongoDatabase), utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) { h.CreateTeamUser(c) })
	router.POST("/token/create", utils.AuthMiddleware(mongoDatabase), utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) { h.CreateToken(c) })
	uploadPermission := utils.CheckPermission(utils.PermissionUpload, utils.ResourceApps, mongoDatabase)
	router.POST("/upload", utils.AuthMiddleware(mongoDatabase), uploadPermission, func(c *gin.Context) { h.UploadApp(c) })
	router.POST("/upload/init", utils.AuthMiddleware(mongoDatabase), uploadPermission, func(c *gin.Context) { h.InitPresignedUpload(c) })
	router.POST("/upload/complete", utils.AuthMiddleware(mongoDatabase), uploadPermission, func(c *gin.Context) { h.CompletePresignedUpload(c) })

	createBody, err := json.Marshal(map[string]interface{}{
		"username": teamUser,
		"password": "password123",
		"permissions": map[string]interface{}{
			"apps":      map[string]interface{}{"upload": true, "allowed": []string{appID}},
			"channels":  map[string]interface{}{"allowed": []string{channelID}},
			"platforms": map[string]interface{}{"allowed": []string{platformID}},
			"archs":     map[string]interface{}{"allowed": []string{archID}},
		},
	})
	require.NoError(t, err)
	req, err := http.NewRequest("POST", "/user/create", bytes.NewReader(createBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "create team user: %s", w.Body.String())

	var stored model.TeamUser
	require.NoError(t, teamUsers.FindOne(ctx, bson.M{"username": teamUser}).Decode(&stored))
	require.Equal(t, []string{appID}, stored.Permissions.Apps.Allowed)
	require.Equal(t, []string{channelID}, stored.Permissions.Channels.Allowed)

	req, err = http.NewRequest("POST", "/login", strings.NewReader(fmt.Sprintf(`{"username":"%s","password":"password123"}`, teamUser)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, "login: %s", w.Body.String())
	var login map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &login))
	token, _ := login["token"].(string)
	require.NotEmpty(t, token)

	revoke := func(t *testing.T, field, id string) func() {
		t.Helper()
		_, err := teamUsers.UpdateOne(ctx, bson.M{"username": teamUser}, bson.M{"$pull": bson.M{field: id}})
		require.NoError(t, err)
		return func() {
			_, err := teamUsers.UpdateOne(ctx, bson.M{"username": teamUser}, bson.M{"$addToSet": bson.M{field: id}})
			require.NoError(t, err)
		}
	}
	payload := func(app, version, channel string) string {
		return fmt.Sprintf(`{"app_name":"%s","version":"%s","channel":"%s","publish":true,"critical":false,"platform":"universalPlatform","arch":"universalArch"}`, app, version, channel)
	}
	artifact := func(app, version string) updaterFeedFile {
		return updaterFeedFile{name: app + ".zip", content: []byte("team scope payload " + app + " " + version)}
	}
	// objectKey is where an upload with these parameters lands, so the test can prove nothing was written there.
	objectKey := func(app, version, channel, name string) string {
		key := utils.BuildObjectPlacement(map[string]interface{}{
			"app_name": app, "version": version, "channel": channel, "platform": "universalPlatform", "arch": "universalArch",
		}, "admin", name, viper.GetViper(), false).Key
		writtenKeys = append(writtenKeys, key)
		return key
	}
	assertNotStored := func(t *testing.T, key string) {
		t.Helper()
		_, err := uploader.StatObject(ctx, bucket, key)
		assert.ErrorIs(t, err, storage.ErrObjectNotFound, "a rejected upload must not write %s", key)
	}
	multipartUploadAs := func(t *testing.T, bearer, data string, file updaterFeedFile) *httptest.ResponseRecorder {
		t.Helper()
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, err := writer.CreateFormFile("file", file.name)
		require.NoError(t, err)
		_, err = part.Write(file.content)
		require.NoError(t, err)
		require.NoError(t, writer.WriteField("data", data))
		require.NoError(t, writer.Close())
		req, err := http.NewRequest("POST", "/upload", body)
		require.NoError(t, err)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	multipartUpload := func(t *testing.T, data string, file updaterFeedFile) *httptest.ResponseRecorder {
		t.Helper()
		return multipartUploadAs(t, token, data, file)
	}
	// assertStoredUnderAdmin checks that a successful upload is recorded and stored under the admin, whoever sent it.
	assertStoredUnderAdmin := func(t *testing.T, w *httptest.ResponseRecorder, app, version, channel string, file updaterFeedFile) {
		t.Helper()
		doc := uploadedVersion(t, w)
		assert.Equal(t, "admin", doc.Owner)
		key := objectKey(app, version, channel, file.name)
		require.Len(t, doc.Artifacts, 1)
		assert.True(t, strings.HasSuffix(doc.Artifacts[0].Link, "/"+key), "link %s must point at %s", doc.Artifacts[0].Link, key)
		stat, err := uploader.StatObject(ctx, bucket, key)
		require.NoError(t, err, "object must be stored under the admin")
		md := md5.Sum(file.content)
		assert.Equal(t, hex.EncodeToString(md[:]), stat.MD5)
	}
	initOK := func(t *testing.T, data string, file updaterFeedFile) presignedInitResponse {
		t.Helper()
		w := doPresignedInit(t, router, token, data, presignedManifest([]updaterFeedFile{file}), nil)
		require.Equal(t, http.StatusOK, w.Code, "init: %s", w.Body.String())
		var resp presignedInitResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		status, body := putPresigned(t, resp, file.name, file.content)
		require.Less(t, status, 300, "PUT: %s", body)
		return resp
	}

	t.Run("multipart_rejects_app_outside_allowed_list", func(t *testing.T) {
		file := artifact(forbiddenApp, "1.0.0")
		w := multipartUpload(t, payload(forbiddenApp, "1.0.0", "nightly"), file)
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "access to this app")
		assertNotStored(t, objectKey(forbiddenApp, "1.0.0", "nightly", file.name))
	})

	t.Run("multipart_upload_within_allowed_lists", func(t *testing.T) {
		file := artifact(allowedApp, "0.9.0")
		w := multipartUpload(t, payload(allowedApp, "0.9.0", "nightly"), file)
		assertStoredUnderAdmin(t, w, allowedApp, "0.9.0", "nightly", file)
	})

	t.Run("api_token_multipart_upload", func(t *testing.T) {
		req, err := http.NewRequest("POST", "/token/create", strings.NewReader(fmt.Sprintf(`{"name":"%s","allowed_apps":["%s"]}`, apiTokenName, appID)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+authToken)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusCreated, w.Code, "create token: %s", w.Body.String())
		var created map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
		apiToken, _ := created["token"].(string)
		require.NotEmpty(t, apiToken)

		file := artifact(allowedApp, "0.9.1")
		w = multipartUploadAs(t, apiToken, payload(allowedApp, "0.9.1", "stable"), file)
		assertStoredUnderAdmin(t, w, allowedApp, "0.9.1", "stable", file)
	})

	t.Run("init_rejects_app_outside_allowed_list", func(t *testing.T) {
		file := artifact(forbiddenApp, "1.0.0")
		w := doPresignedInit(t, router, token, payload(forbiddenApp, "1.0.0", "nightly"), presignedManifest([]updaterFeedFile{file}), nil)
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		count, err := pendingUploads.CountDocuments(ctx, bson.M{"username": teamUser})
		require.NoError(t, err)
		assert.Zero(t, count, "a rejected init must not create a pending upload")
	})

	t.Run("complete_rechecks_app_access_and_releases", func(t *testing.T) {
		file := artifact(allowedApp, "1.0.0")
		upload := initOK(t, payload(allowedApp, "1.0.0", "nightly"), file)

		restore := revoke(t, "permissions.apps.allowed", appID)
		w := doPresignedComplete(t, router, token, upload.UploadID)
		restore()
		require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		var pending struct {
			State string `bson:"state"`
		}
		require.NoError(t, pendingUploads.FindOne(ctx, bson.M{"_id": upload.UploadID}).Decode(&pending))
		assert.Equal(t, "pending", pending.State, "a denied complete must stay retryable")

		doc := uploadedVersion(t, doPresignedComplete(t, router, token, upload.UploadID))
		assert.Equal(t, "admin", doc.Owner, "a team user's upload is stored under their admin")
	})

	t.Run("init_rejects_entities_outside_allowed_lists", func(t *testing.T) {
		cases := []struct {
			field, id, message string
		}{
			{"permissions.channels.allowed", channelID, "access to this channel"},
			{"permissions.platforms.allowed", platformID, "access to this platform"},
			{"permissions.archs.allowed", archID, "access to this architecture"},
		}
		for _, tc := range cases {
			file := artifact(allowedApp, "1.1.0")
			restore := revoke(t, tc.field, tc.id)
			w := doPresignedInit(t, router, token, payload(allowedApp, "1.1.0", "nightly"), presignedManifest([]updaterFeedFile{file}), nil)
			restore()
			assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s", tc.field, w.Body.String())
			assert.Contains(t, w.Body.String(), tc.message, tc.field)
		}
	})

	t.Run("complete_rechecks_channel_access_before_storage", func(t *testing.T) {
		file := artifact(allowedApp, "1.2.0")
		upload := initOK(t, payload(allowedApp, "1.2.0", "nightly"), file)

		restore := revoke(t, "permissions.channels.allowed", channelID)
		w := doPresignedComplete(t, router, token, upload.UploadID)
		restore()
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "access to this channel")
		assertNotStored(t, objectKey(allowedApp, "1.2.0", "nightly", file.name))
	})

	t.Run("multipart_rejects_channel_outside_allowed_list_before_storage", func(t *testing.T) {
		file := artifact(allowedApp, "1.3.0")
		restore := revoke(t, "permissions.channels.allowed", channelID)
		w := multipartUpload(t, payload(allowedApp, "1.3.0", "nightly"), file)
		restore()
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "access to this channel")
		assertNotStored(t, objectKey(allowedApp, "1.3.0", "nightly", file.name))
	})
}

// func TestSquirrelReleases(t *testing.T) {
// 	router := gin.Default()
// 	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
// 	router.GET("/update/:owner/:app/:channel/:platform/:arch/:version/RELEASES", func(c *gin.Context) {
// 		handler.SquirrelReleases(c)
// 	})

// 	// Define test scenarios for SquirrelReleases handler
// 	testScenarios := []struct {
// 		Owner        string
// 		AppName      string
// 		ChannelName  string
// 		Platform     string
// 		Arch         string
// 		Version      string
// 		ExpectedCode int
// 		TestName     string
// 		ExpectedBody string
// 	}{
// 		{
// 			Owner:        "admin",
// 			AppName:      "updaters",
// 			ChannelName:  "stable",
// 			Platform:     "windows",
// 			Arch:         "universalArch",
// 			Version:      "0.0.1.137",
// 			ExpectedCode: http.StatusFound, // 302 redirect
// 			TestName:     "SquirrelReleasesUpdateAvailable",
// 			ExpectedBody: "RELEASES FILE FOR WINDOWS sqirrel",
// 		},
// 		{
// 			Owner:        "admin",
// 			AppName:      "updaters",
// 			ChannelName:  "stable",
// 			Platform:     "windows",
// 			Arch:         "universalArch",
// 			Version:      "0.0.6.137",
// 			ExpectedCode: http.StatusFound, // 302 redirect
// 			TestName:     "SquirrelReleasesUpdateNotAvailable",
// 			ExpectedBody: "RELEASES FILE FOR WINDOWS sqirrel",
// 		},
// 		// {
// 		// 	Owner:        "admin",
// 		// 	AppName:      "nonexistent",
// 		// 	ChannelName:  "stable",
// 		// 	Platform:     "windows",
// 		// 	Arch:         "universalArch",
// 		// 	Version:      "0.0.1.137",
// 		// 	ExpectedCode: http.StatusBadRequest, // Should return error for non-existent app
// 		// 	TestName:     "SquirrelReleasesNonExistentApp",
// 		// },
// 	}

// 	// Run test scenarios
// 	for _, scenario := range testScenarios {
// 		t.Run(scenario.TestName, func(t *testing.T) {
// 			// Create URL with parameters
// 			url := fmt.Sprintf("/update/%s/%s/%s/%s/%s/%s/RELEASES",
// 				scenario.Owner,
// 				scenario.AppName,
// 				scenario.ChannelName,
// 				scenario.Platform,
// 				scenario.Arch,
// 				scenario.Version,
// 			)

// 			// Create request with proper host information
// 			req, err := http.NewRequest("GET", url, nil)
// 			if err != nil {
// 				t.Fatal(err)
// 			}

// 			// Create response recorder
// 			w := httptest.NewRecorder()

// 			// Serve the request
// 			router.ServeHTTP(w, req)

// 			// Log full response for debugging
// 			logrus.Infof("=== Test: %s ===", scenario.TestName)
// 			logrus.Infof("Status Code: %d", w.Code)
// 			logrus.Infof("Headers: %v", w.Header())
// 			logrus.Infof("Body: %s", w.Body.String())
// 			logrus.Infof("==================")

// 			// Check status code
// 			assert.Equal(t, scenario.ExpectedCode, w.Code, "Expected status code %d, got %d", scenario.ExpectedCode, w.Code)
// 			// For 302 Found (redirect), check the Location header and HTML body
// 			locationHeader := w.Header().Get("Location")
// 			logrus.Infof("Location Header: %s", locationHeader)
// 			if locationHeader != "" {
// 				// If Location header is set, that's the redirect URL
// 				// var expectedURL string
// 				// if url, exists := scenario.ExpectedJSON["url"]; exists {
// 				// 	expectedURL = url.(string)
// 				// } else if updateURL, exists := scenario.ExpectedJSON["update_url_yml"]; exists {
// 				// 	expectedURL = updateURL.(string)
// 				// } else {
// 				// 	t.Fatal("Neither 'url' nor 'update_url_yml' found in ExpectedJSON")
// 				// }
// 				// assert.Equal(t, expectedURL, locationHeader)
// 				body := checkFileContent(t, locationHeader)
// 				logrus.Infof("asserting that body: %s, contains: %s", body, scenario.ExpectedBody)
// 				assert.Contains(t, body, scenario.ExpectedBody)
// 			} else {
// 				// If no Location header, check HTML body for redirect link
// 				body := w.Body.String()
// 				logrus.Infof("Body in squirrel win releases: %s", body)
// 				// expectedURL := scenario.ExpectedJSON["url"].(string)
// 				// Check if the expected URL is present in the HTML body
// 				// assert.Contains(t, body, expectedURL)
// 			}
// 			// // For 302 redirects, check if Location header is present
// 			// if scenario.ExpectedCode == http.StatusFound {
// 			// 	locationHeader := w.Header().Get("Location")
// 			// 	assert.NotEmpty(t, locationHeader, "Location header should be present for 302 redirect")

// 			// 	// Log the redirect URL for debugging
// 			// 	logrus.Infof("Redirect URL for %s: %s", scenario.TestName, locationHeader)
// 			// }

// 			// // For error cases, check if error message is present
// 			// if scenario.ExpectedCode == http.StatusBadRequest {
// 			// 	var response map[string]interface{}
// 			// 	err := json.Unmarshal(w.Body.Bytes(), &response)
// 			// 	assert.NoError(t, err, "Should be able to parse error response as JSON")
// 			// 	assert.Contains(t, response, "error", "Error response should contain 'error' field")
// 			// }
// 		})
// 	}
// }

var cicdToken string
var cicdTokenID string
var cicdTokenSecondUserID string
var cicdTokenAdminAppID string
var cicdTokenSecondAdminAppID string

func TestTokenFlow01Create(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	appHandler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/token/create", utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		appHandler.CreateToken(c)
	})

	adminAppID := primitive.NewObjectID()
	secondAdminAppID := primitive.NewObjectID()
	collection := mongoDatabase.Collection("apps_meta")

	_, err := collection.InsertMany(context.TODO(), []interface{}{
		bson.M{"_id": adminAppID, "owner": "admin", "app_name": "token-flow-admin-app"},
		bson.M{"_id": secondAdminAppID, "owner": "administrator", "app_name": "token-flow-admin-second-app"},
	})
	assert.NoError(t, err)

	cicdTokenAdminAppID = adminAppID.Hex()
	cicdTokenSecondAdminAppID = secondAdminAppID.Hex()

	adminPayload := fmt.Sprintf(`{"name":"cicd-token-admin","allowed_apps":["%s"]}`, cicdTokenAdminAppID)
	adminReq, err := http.NewRequest("POST", "/token/create", bytes.NewBufferString(adminPayload))
	if err != nil {
		t.Fatal(err)
	}
	adminReq.Header.Set("Content-Type", "application/json")
	adminReq.Header.Set("Authorization", "Bearer "+authToken)
	adminW := httptest.NewRecorder()
	router.ServeHTTP(adminW, adminReq)
	assert.Equal(t, http.StatusCreated, adminW.Code)

	var adminResponse map[string]interface{}
	err = json.Unmarshal(adminW.Body.Bytes(), &adminResponse)
	if err != nil {
		t.Fatal(err)
	}

	tokenValue, tokenExists := adminResponse["token"]
	assert.True(t, tokenExists)
	var ok bool
	cicdToken, ok = tokenValue.(string)
	require.True(t, ok, adminW.Body.String())
	assert.NotEmpty(t, cicdToken)

	tokenIDValue, tokenIDExists := adminResponse["id"]
	assert.True(t, tokenIDExists)
	cicdTokenID = tokenIDValue.(string)
	assert.NotEmpty(t, cicdTokenID)

	secondPayload := fmt.Sprintf(`{"name":"cicd-token-second-admin","allowed_apps":["%s"]}`, cicdTokenSecondAdminAppID)
	secondReq, err := http.NewRequest("POST", "/token/create", bytes.NewBufferString(secondPayload))
	if err != nil {
		t.Fatal(err)
	}
	secondReq.Header.Set("Content-Type", "application/json")
	secondReq.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	secondW := httptest.NewRecorder()
	router.ServeHTTP(secondW, secondReq)
	assert.Equal(t, http.StatusCreated, secondW.Code)

	var secondResponse map[string]interface{}
	err = json.Unmarshal(secondW.Body.Bytes(), &secondResponse)
	if err != nil {
		t.Fatal(err)
	}

	secondTokenValue, secondTokenExists := secondResponse["token"]
	assert.True(t, secondTokenExists)
	secondToken, ok := secondTokenValue.(string)
	require.True(t, ok, secondW.Body.String())
	assert.NotEmpty(t, secondToken)
	assert.NoError(t, os.Setenv("cicdTokenSecondUser", secondToken))

	secondTokenIDValue, secondTokenIDExists := secondResponse["id"]
	assert.True(t, secondTokenIDExists)
	cicdTokenSecondUserID = secondTokenIDValue.(string)
	assert.NotEmpty(t, cicdTokenSecondUserID)
}

func TestTokenCreateWithPastExpirationDate(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	appHandler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/token/create", utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		appHandler.CreateToken(c)
	})

	adminPastExpiryAppID := primitive.NewObjectID()
	_, err := mongoDatabase.Collection("apps_meta").InsertOne(context.TODO(), bson.M{
		"_id":      adminPastExpiryAppID,
		"owner":    "admin",
		"app_name": "token-past-expiry-app",
	})
	assert.NoError(t, err)
	defer func() {
		_, cleanupErr := mongoDatabase.Collection("apps_meta").DeleteOne(context.TODO(), bson.M{"_id": adminPastExpiryAppID})
		assert.NoError(t, cleanupErr)
	}()

	pastTime := time.Now().Add(-1 * time.Minute).UTC().Format(time.RFC3339Nano)
	payload := fmt.Sprintf(`{"name":"token-with-past-expiry","allowed_apps":["%s"],"expires_at":"%s"}`, adminPastExpiryAppID.Hex(), pastTime)
	req, err := http.NewRequest("POST", "/token/create", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"expires_at must be in the future"}`, w.Body.String())
}

func TestTokenExpiresImmediatelyAndReturnsUnauthorized(t *testing.T) {
	createRouter := gin.Default()
	createRouter.Use(utils.AuthMiddleware(mongoDatabase))

	appHandler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	createRouter.POST("/token/create", utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		appHandler.CreateToken(c)
	})

	adminShortExpiryAppID := primitive.NewObjectID()
	_, err := mongoDatabase.Collection("apps_meta").InsertOne(context.TODO(), bson.M{
		"_id":      adminShortExpiryAppID,
		"owner":    "admin",
		"app_name": "token-short-expiry-app",
	})
	assert.NoError(t, err)
	defer func() {
		_, cleanupErr := mongoDatabase.Collection("apps_meta").DeleteOne(context.TODO(), bson.M{"_id": adminShortExpiryAppID})
		assert.NoError(t, cleanupErr)
	}()

	expiresSoon := time.Now().Add(250 * time.Millisecond).UTC().Format(time.RFC3339Nano)
	createPayload := fmt.Sprintf(`{"name":"token-short-expiry","allowed_apps":["%s"],"expires_at":"%s"}`, adminShortExpiryAppID.Hex(), expiresSoon)
	createReq, err := http.NewRequest("POST", "/token/create", bytes.NewBufferString(createPayload))
	if err != nil {
		t.Fatal(err)
	}
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+authToken)

	createW := httptest.NewRecorder()
	createRouter.ServeHTTP(createW, createReq)
	assert.Equal(t, http.StatusCreated, createW.Code)

	var createResponse map[string]interface{}
	err = json.Unmarshal(createW.Body.Bytes(), &createResponse)
	if err != nil {
		t.Fatal(err)
	}
	shortLivedToken, ok := createResponse["token"].(string)
	assert.True(t, ok)
	assert.NotEmpty(t, shortLivedToken)

	shortLivedTokenID, ok := createResponse["id"].(string)
	assert.True(t, ok)
	defer func() {
		deleteRouter := gin.Default()
		deleteRouter.Use(utils.AuthMiddleware(mongoDatabase))
		deleteRouter.DELETE("/token/delete", utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
			appHandler.DeleteToken(c)
		})

		deleteReq, deleteErr := http.NewRequest("DELETE", "/token/delete", bytes.NewBufferString(fmt.Sprintf(`{"id":"%s"}`, shortLivedTokenID)))
		assert.NoError(t, deleteErr)
		deleteReq.Header.Set("Content-Type", "application/json")
		deleteReq.Header.Set("Authorization", "Bearer "+authToken)
		deleteW := httptest.NewRecorder()
		deleteRouter.ServeHTTP(deleteW, deleteReq)
		assert.Equal(t, http.StatusOK, deleteW.Code, deleteW.Body.String())
	}()

	time.Sleep(500 * time.Millisecond)
	useRouter := gin.Default()
	useRouter.Use(utils.AuthMiddleware(mongoDatabase))
	useRouter.POST("/test/upload", utils.CheckPermission(utils.PermissionUpload, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"result": "ok"})
	})

	useReq, err := http.NewRequest("POST", "/test/upload", nil)
	if err != nil {
		t.Fatal(err)
	}
	useReq.Header.Set("Authorization", "Bearer "+shortLivedToken)

	useW := httptest.NewRecorder()
	useRouter.ServeHTTP(useW, useReq)

	assert.Equal(t, http.StatusUnauthorized, useW.Code)
	assert.Equal(t, `{"error":"token expired"}`, useW.Body.String())
}

func TestTokenMiddlewareFlowForBothTokens(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	router.POST("/test/app/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"result": "ok"})
	})
	router.POST("/test/upload", utils.CheckPermission(utils.PermissionUpload, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"result": "ok"})
	})
	router.GET("/test/token/list", utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"result": "ok"})
	})

	secondToken := os.Getenv("cicdTokenSecondUser")
	assert.NotEmpty(t, cicdToken)
	assert.NotEmpty(t, secondToken)

	testTokens := []struct {
		name  string
		token string
	}{
		{name: "first api token", token: cicdToken},
		{name: "second api token", token: secondToken},
	}

	for _, tokenCase := range testTokens {
		t.Run(tokenCase.name, func(t *testing.T) {
			createReq, err := http.NewRequest("POST", "/test/app/create", nil)
			if err != nil {
				t.Fatal(err)
			}
			createReq.Header.Set("Authorization", "Bearer "+tokenCase.token)
			createW := httptest.NewRecorder()
			router.ServeHTTP(createW, createReq)
			assert.Equal(t, http.StatusForbidden, createW.Code)
			var createResponse map[string]interface{}
			err = json.Unmarshal(createW.Body.Bytes(), &createResponse)
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, "API tokens are restricted to app upload", createResponse["error"])

			uploadReq, err := http.NewRequest("POST", "/test/upload", nil)
			if err != nil {
				t.Fatal(err)
			}
			uploadReq.Header.Set("Authorization", "Bearer "+tokenCase.token)
			uploadW := httptest.NewRecorder()
			router.ServeHTTP(uploadW, uploadReq)
			assert.Equal(t, http.StatusOK, uploadW.Code)

			adminOnlyReq, err := http.NewRequest("GET", "/test/token/list", nil)
			if err != nil {
				t.Fatal(err)
			}
			adminOnlyReq.Header.Set("Authorization", "Bearer "+tokenCase.token)
			adminOnlyW := httptest.NewRecorder()
			router.ServeHTTP(adminOnlyW, adminOnlyReq)
			assert.Equal(t, http.StatusForbidden, adminOnlyW.Code)
			var adminOnlyResponse map[string]interface{}
			err = json.Unmarshal(adminOnlyW.Body.Bytes(), &adminOnlyResponse)
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, "Admin JWT is required", adminOnlyResponse["error"])
		})
	}
}

func TestTokenFlow02List(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	appHandler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/token/list", utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		appHandler.ListTokens(c)
	})

	adminReq, err := http.NewRequest("GET", "/token/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	adminReq.Header.Set("Authorization", "Bearer "+authToken)
	adminW := httptest.NewRecorder()
	router.ServeHTTP(adminW, adminReq)
	assert.Equal(t, http.StatusOK, adminW.Code)

	var adminResponse map[string]interface{}
	err = json.Unmarshal(adminW.Body.Bytes(), &adminResponse)
	if err != nil {
		t.Fatal(err)
	}

	adminTokens, ok := adminResponse["tokens"].([]interface{})
	assert.True(t, ok)
	adminTokenFound := false
	secondUserTokenVisibleForAdmin := false
	for _, token := range adminTokens {
		tokenMap, mapOk := token.(map[string]interface{})
		if !mapOk {
			continue
		}
		if tokenMap["id"] == cicdTokenID {
			adminTokenFound = true
		}
		if tokenMap["id"] == cicdTokenSecondUserID {
			secondUserTokenVisibleForAdmin = true
		}
	}
	assert.True(t, adminTokenFound)
	assert.False(t, secondUserTokenVisibleForAdmin)

	secondReq, err := http.NewRequest("GET", "/token/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	secondReq.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	secondW := httptest.NewRecorder()
	router.ServeHTTP(secondW, secondReq)
	assert.Equal(t, http.StatusOK, secondW.Code)

	var secondResponse map[string]interface{}
	err = json.Unmarshal(secondW.Body.Bytes(), &secondResponse)
	if err != nil {
		t.Fatal(err)
	}

	secondTokens, ok := secondResponse["tokens"].([]interface{})
	assert.True(t, ok)
	secondTokenFound := false
	adminTokenVisibleForSecondUser := false
	for _, token := range secondTokens {
		tokenMap, mapOk := token.(map[string]interface{})
		if !mapOk {
			continue
		}
		if tokenMap["id"] == cicdTokenSecondUserID {
			secondTokenFound = true
		}
		if tokenMap["id"] == cicdTokenID {
			adminTokenVisibleForSecondUser = true
		}
	}
	assert.True(t, secondTokenFound)
	assert.False(t, adminTokenVisibleForSecondUser)
	assert.NotEmpty(t, os.Getenv("cicdTokenSecondUser"))
}

func TestTokenFlow03Delete(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	appHandler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/token/delete", utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		appHandler.DeleteToken(c)
	})

	adminPayload := fmt.Sprintf(`{"id":"%s"}`, cicdTokenID)
	adminReq, err := http.NewRequest("DELETE", "/token/delete", bytes.NewBufferString(adminPayload))
	if err != nil {
		t.Fatal(err)
	}
	adminReq.Header.Set("Content-Type", "application/json")
	adminReq.Header.Set("Authorization", "Bearer "+authToken)
	adminW := httptest.NewRecorder()
	router.ServeHTTP(adminW, adminReq)
	assert.Equal(t, http.StatusOK, adminW.Code)

	secondPayload := fmt.Sprintf(`{"id":"%s"}`, cicdTokenSecondUserID)
	secondReq, err := http.NewRequest("DELETE", "/token/delete", bytes.NewBufferString(secondPayload))
	if err != nil {
		t.Fatal(err)
	}
	secondReq.Header.Set("Content-Type", "application/json")
	secondReq.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	secondW := httptest.NewRecorder()
	router.ServeHTTP(secondW, secondReq)
	assert.Equal(t, http.StatusOK, secondW.Code)

	idsForCleanup := []primitive.ObjectID{}
	if cicdTokenAdminAppID != "" {
		appID, parseErr := primitive.ObjectIDFromHex(cicdTokenAdminAppID)
		assert.NoError(t, parseErr)
		if parseErr == nil {
			idsForCleanup = append(idsForCleanup, appID)
		}
	}
	if cicdTokenSecondAdminAppID != "" {
		appID, parseErr := primitive.ObjectIDFromHex(cicdTokenSecondAdminAppID)
		assert.NoError(t, parseErr)
		if parseErr == nil {
			idsForCleanup = append(idsForCleanup, appID)
		}
	}
	if len(idsForCleanup) > 0 {
		_, err = mongoDatabase.Collection("apps_meta").DeleteMany(context.TODO(), bson.M{"_id": bson.M{"$in": idsForCleanup}})
		assert.NoError(t, err)
	}
}

func TestUpdateSpecificAppWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	// Define the route for the update endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/apps/update", func(c *gin.Context) {
		handler.UpdateSpecificApp(c)
	})

	// Create a file to update (you can replace this with a test file path).
	filePaths := []string{"LICENSE", "LICENSE"}
	for _, filePath := range filePaths {
		file, err := os.Open(filePath)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		combinations := []struct {
			ID          string
			AppVersion  string
			ChannelName string
			Published   bool
			Critical    bool
			Platform    string
			Arch        string
			Changelog   string
		}{
			{uploadedAppIDs[1], "0.0.2.137", "nightly", true, true, "universalPlatform", "universalArch", "### Changelog"},
		}

		// Iterate through the combinations and update the file for each combination.
		for _, combo := range combinations {
			w := httptest.NewRecorder()
			// Reset the request body for each iteration.
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			part, err := writer.CreateFormFile("file", filepath.Base(filePath))
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(part, file)
			if err != nil {
				t.Fatal(err)
			}
			// Create a POST request for the update endpoint with the current combination.
			dataPart, err := writer.CreateFormField("data")
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"id": "%s", "app_name": "testapp", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "platform": "%s", "arch": "%s", "changelog": "%s"}`, combo.ID, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Platform, combo.Arch, combo.Changelog)
			_, err = dataPart.Write([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}

			// Close the writer to finalize the form
			err = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			// logrus.Infoln("Body: ", body)
			req, err := http.NewRequest("POST", "/apps/update", body)
			if err != nil {
				t.Fatal(err)
			}

			// Set the Content-Type header for multipart/form-data.
			req.Header.Set("Content-Type", writer.FormDataContentType())

			// Set the Authorization header.
			req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)
			// Check the response status code. Platform names are scoped to the owner, so the
			// first admin's platform does not exist for the second one.
			assert.Equal(t, http.StatusBadRequest, w.Code)

			expected := `{"error":"wrong name of platform. Platform does not exist"}`
			assert.Equal(t, expected, w.Body.String())
		}
	}
}

func TestUpdateSpecificApp(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	// Define the route for the update endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/apps/update", func(c *gin.Context) {
		handler.UpdateSpecificApp(c)
	})

	// Create a file to update (you can replace this with a test file path).
	filePaths := []string{"LICENSE", "LICENSE"}
	for _, filePath := range filePaths {
		file, err := os.Open(filePath)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		combinations := []struct {
			ID          string
			AppVersion  string
			ChannelName string
			Published   bool
			Critical    bool
			Platform    string
			Arch        string
			Changelog   string
		}{
			{uploadedAppIDs[1], "0.0.2.137", "nightly", true, true, "universalPlatform", "universalArch", "### Changelog"},
		}

		// Iterate through the combinations and update the file for each combination.
		for _, combo := range combinations {
			w := httptest.NewRecorder()
			// Reset the request body for each iteration.
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			// LICENSE is already stored for this version; re-sending it is rejected with 409
			// (TestUploadRejectsBeforeWriting), so only the metadata is updated here.
			// Create a POST request for the update endpoint with the current combination.
			dataPart, err := writer.CreateFormField("data")
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"id": "%s", "app_name": "testapp", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "platform": "%s", "arch": "%s", "changelog": "%s"}`, combo.ID, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Platform, combo.Arch, combo.Changelog)
			_, err = dataPart.Write([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}

			// Close the writer to finalize the form
			err = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			// logrus.Infoln("Body: ", body)
			req, err := http.NewRequest("POST", "/apps/update", body)
			if err != nil {
				t.Fatal(err)
			}

			// Set the Content-Type header for multipart/form-data.
			req.Header.Set("Content-Type", writer.FormDataContentType())

			// Set the Authorization header.
			req.Header.Set("Authorization", "Bearer "+authToken)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)
			// Check the response status code.
			assert.Equal(t, http.StatusOK, w.Code)

			// Check the response status code.
			assert.Equal(t, http.StatusOK, w.Code)

			expected := `{"updatedResult.Updated":true}`
			assert.Equal(t, expected, w.Body.String())
		}
	}
}

func TestSearch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.5.137",
			Channel:   "stable",
			Published: false,
			Critical:  false,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.5.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.4.137",
			Channel:   "stable",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.4.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.3.137",
			Channel:   "nightly",
			Published: false,
			Critical:  false,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.3.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.2.137",
			Channel:   "nightly",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.2.137",
					Changes: "### Changelog",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestFilterSearchWithChannel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&channel=nightly", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	fmt.Println(w.Body.String())
	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.3.137",
			Channel:   "nightly",
			Published: false,
			Critical:  false,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.3.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.2.137",
			Channel:   "nightly",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.2.137",
					Changes: "### Changelog",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestFilterSearchWithChannelAndPublished(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&channel=stable&published=true", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	fmt.Println(w.Body.String())
	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.4.137",
			Channel:   "stable",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.4.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestFilterSearchWithChannelAndPublishedAndCritical(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&channel=stable&published=true&critical=true", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	fmt.Println(w.Body.String())
	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.4.137",
			Channel:   "stable",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.4.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestFilterSearchWithChannelAndPublishedAndCriticalAndPlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&channel=nightly&published=true&critical=true&platform=universalPlatform", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	fmt.Println(w.Body.String())
	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.2.137",
			Channel:   "nightly",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.2.137",
					Changes: "### Changelog",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestFilterSearchWithChannelAndPublishedAndCriticalAndPlatformAndArch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&channel=stable&published=true&critical=true&platform=universalPlatform&arch=universalArch", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	fmt.Println(w.Body.String())
	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{

		{
			AppName:   "testapp",
			Version:   "0.0.4.137",
			Channel:   "stable",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.4.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestSearchOnlyPublished(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&published=true", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.4.137",
			Channel:   "stable",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.4.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.2.137",
			Channel:   "nightly",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.2.137",
					Changes: "### Changelog",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestSearchOnlyCritical(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&critical=true", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.4.137",
			Channel:   "stable",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.4.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.2.137",
			Channel:   "nightly",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.2.137",
					Changes: "### Changelog",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestSearchOnlyUniversalPlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /search endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/search", func(c *gin.Context) {
		handler.GetAppByName(c)
	})

	// Create a POST request for the /search endpoint.
	req, err := http.NewRequest("GET", "/search?app_name=testapp&platform=universalPlatform", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	// Define the expected JSON response as a slice of AppInfo.
	type AppInfo struct {
		ID         string                              `json:"ID"`
		AppID      string                              `json:"AppID"`
		AppName    string                              `json:"AppName"`
		Version    string                              `json:"Version"`
		Channel    string                              `json:"Channel"`
		Published  bool                                `json:"Published"`
		Critical   bool                                `json:"Critical"`
		Artifacts  []model.SpecificArtifactsWithoutIDs `json:"Artifacts" bson:"artifacts"`
		Changelog  []model.Changelog                   `json:"Changelog" bson:"changelog"`
		Updated_at string                              `json:"Updated_at"`
	}
	type AppResponse struct {
		Items []AppInfo `json:"items"`
		Total int       `json:"total"`
		Page  int       `json:"page"`
		Limit int       `json:"limit"`
	}

	expected := []AppInfo{
		{
			AppName:   "testapp",
			Version:   "0.0.5.137",
			Channel:   "stable",
			Published: false,
			Critical:  false,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.5.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.4.137",
			Channel:   "stable",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.4.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.3.137",
			Channel:   "nightly",
			Published: false,
			Critical:  false,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.3.137",
					Changes: "",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
		{
			AppName:   "testapp",
			Version:   "0.0.2.137",
			Channel:   "nightly",
			Published: true,
			Critical:  true,
			Artifacts: []model.SpecificArtifactsWithoutIDs{
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".dmg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  ".pkg",
				},
				{
					Platform: "universalPlatform",
					Arch:     "universalArch",
					Package:  "",
				},
			},
			Changelog: []model.Changelog{
				{
					Version: "0.0.2.137",
					Changes: "### Changelog",
					Date:    time.Now().Format("2006-01-02"),
				},
			},
		},
	}

	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (AppName, Version, Channel, Changelog) for each item in the response.
	if len(actual.Items) != len(expected) {
		t.Fatalf("Expected %d apps but got %d", len(expected), len(actual.Items))
	}

	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Items[i].AppName)
		assert.Equal(t, expectedApp.Version, actual.Items[i].Version)
		assert.Equal(t, expectedApp.Channel, actual.Items[i].Channel)
		assert.Equal(t, expectedApp.Published, actual.Items[i].Published)

		if len(expectedApp.Artifacts) != len(actual.Items[i].Artifacts) {
			t.Fatalf("Expected %d artifacts for app %s with version %s but got %d", len(expectedApp.Artifacts), expectedApp.ID, expectedApp.Version, len(actual.Items[i].Artifacts))
		}
		for j, expectedArtifact := range expectedApp.Artifacts {
			assert.Equal(t, expectedArtifact.Platform, actual.Items[i].Artifacts[j].Platform)
			assert.Equal(t, expectedArtifact.Arch, actual.Items[i].Artifacts[j].Arch)
			assert.Equal(t, expectedArtifact.Package, actual.Items[i].Artifacts[j].Package)
		}

		if len(expectedApp.Changelog) != len(actual.Items[i].Changelog) {
			t.Fatalf("Expected %d changelog entries for app %s but got %d", len(expectedApp.Changelog), expectedApp.ID, len(actual.Items[i].Changelog))
		}
		for c, expectedChanges := range expectedApp.Changelog {
			assert.Equal(t, expectedChanges.Version, actual.Items[i].Changelog[c].Version)
			assert.Equal(t, expectedChanges.Changes, actual.Items[i].Changelog[c].Changes)
			assert.Equal(t, expectedChanges.Date, actual.Items[i].Changelog[c].Date)
		}
	}

	assert.Equal(t, 1, actual.Page)
	assert.Equal(t, 9, actual.Limit)
	assert.Equal(t, len(expected), actual.Total)
}

func TestFetchkLatestVersionOfApp(t *testing.T) {
	router := gin.Default()
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/apps/latest", func(c *gin.Context) {
		handler.FetchLatestVersionOfApp(c)
	})
	// Define test scenarios.
	testScenarios := []struct {
		AppName      string
		ChannelName  string
		ExpectedJSON map[string]interface{}
		ExpectedCode int
		Platform     string
		Arch         string
		TestName     string
		Owner        string
	}{
		{
			AppName:     "testapp",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"nightly": map[string]interface{}{
					"universalPlatform": map[string]interface{}{
						"universalArch": map[string]interface{}{
							"dmg": map[string]interface{}{
								"url":     fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137.dmg"),
								"version": "0.0.2.137",
							},
							"pkg": map[string]interface{}{
								"url":     fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137.pkg"),
								"version": "0.0.2.137",
							},
							"no-extension": map[string]interface{}{
								"url":     fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137"),
								"version": "0.0.2.137",
							},
						},
					},
				},
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "testapp",
			ChannelName: "stable",
			ExpectedJSON: map[string]interface{}{
				"stable": map[string]interface{}{
					"universalPlatform": map[string]interface{}{
						"universalArch": map[string]interface{}{
							"dmg": map[string]interface{}{
								"url":     fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137.dmg"),
								"version": "0.0.4.137",
							},
							"pkg": map[string]interface{}{
								"url":     fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137.pkg"),
								"version": "0.0.4.137",
							},
							"no-extension": map[string]interface{}{
								"url":     fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137"),
								"version": "0.0.4.137",
							},
						},
					},
				},
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "StableUpdateAvailable",
			Owner:        "admin",
		},
	}

	for _, scenario := range testScenarios {
		t.Run(scenario.TestName, func(t *testing.T) {
			w := httptest.NewRecorder()

			// Create a GET request for checking the version.
			req, err := http.NewRequest("GET", fmt.Sprintf("/apps/latest?app_name=%s&channel=%s&platform=%s&arch=%s&owner=%s", scenario.AppName, scenario.ChannelName, scenario.Platform, scenario.Arch, scenario.Owner), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(utils.DownloadTokenHeader, testappDownloadToken(t, scenario.ChannelName))

			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, scenario.ExpectedCode, w.Code)

			var actual map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &actual)
			if err != nil {
				t.Fatal(err)
			}

			// Compare the response with the expected values.
			assert.Equal(t, scenario.ExpectedJSON, actual)
		})
	}
}
func TestCheckVersion(t *testing.T) {
	router := gin.Default()
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/checkVersion", func(c *gin.Context) {
		handler.FindLatestVersion(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()

	sdkClient := faynosync.NewClient(faynosync.Config{
		EdgeURL: s3Endpoint,
		BaseURL: server.URL,
	})

	decodeScenarioValue := func(raw string) string {
		decoded, err := url.QueryUnescape(raw)
		if err != nil {
			return raw
		}
		return decoded
	}

	// Define test scenarios.
	testScenarios := []struct {
		AppName      string
		Version      string
		ChannelName  string
		ExpectedJSON map[string]interface{}
		ExpectedCode int
		Published    bool
		Platform     string
		Arch         string
		TestName     string
		Owner        string
	}{
		{
			AppName:     "public%20testapp",
			Version:     "0.0.1.137",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				// "changelog":        "### Changelog\n",
				"update_available":  false,
				"critical":          false,
				"possible_rollback": false,
				"update_url_dmg":    fmt.Sprintf("%s/%s", s3Endpoint, "public%20testapp-admin/nightly/universalPlatform/universalArch/public%20testapp-0.0.1.137.dmg"),
				"update_url_pkg":    fmt.Sprintf("%s/%s", s3Endpoint, "public%20testapp-admin/nightly/universalPlatform/universalArch/public%20testapp-0.0.1.137.pkg"),
				"update_url":        fmt.Sprintf("%s/%s", s3Endpoint, "public%20testapp-admin/nightly/universalPlatform/universalArch/public%20testapp-0.0.1.137"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.2.137",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"update_available":  false,
				"critical":          false,
				"possible_rollback": false,
				"update_url_dmg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137.dmg"),
				"update_url_pkg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137.pkg"),
				"update_url":        fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.3.137",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"critical":          true,
				"possible_rollback": true,
				"changelog":         "### Changelog\n",
				"update_available":  false,
				"update_url_dmg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137.dmg"),
				"update_url_pkg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137.pkg"),
				"update_url":        fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.137"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.4.137",
			ChannelName: "stable",
			ExpectedJSON: map[string]interface{}{
				"update_available":  false,
				"critical":          false,
				"possible_rollback": false,
				"update_url_dmg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137.dmg"),
				"update_url_pkg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137.pkg"),
				"update_url":        fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "StableUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.5.137",
			ChannelName: "stable",
			ExpectedJSON: map[string]interface{}{
				"update_available":  false,
				"critical":          true,
				"possible_rollback": true,
				"update_url_dmg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137.dmg"),
				"update_url_pkg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137.pkg"),
				"update_url":        fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.137"),
			},
			ExpectedCode: http.StatusOK,
			// Published:    false,
			Platform: "universalPlatform",
			Arch:     "universalArch",
			TestName: "StableUpdateAvailable",
			Owner:    "admin",
		},
	}

	for _, scenario := range testScenarios {
		t.Run(scenario.TestName, func(t *testing.T) {
			w := httptest.NewRecorder()

			// Create a GET request for checking the version.
			req, err := http.NewRequest("GET", fmt.Sprintf("/checkVersion?app_name=%s&version=%s&channel=%s&platform=%s&arch=%s&owner=%s", scenario.AppName, scenario.Version, scenario.ChannelName, scenario.Platform, scenario.Arch, scenario.Owner), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(utils.DownloadTokenHeader, testappDownloadToken(t, scenario.ChannelName))

			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, scenario.ExpectedCode, w.Code)

			var actual map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &actual)
			if err != nil {
				t.Fatal(err)
			}

			// Compare the response with the expected values.
			assert.Equal(t, scenario.ExpectedJSON, actual)

			checkOpts := faynosync.CheckOptions{
				Owner:    decodeScenarioValue(scenario.Owner),
				AppName:  decodeScenarioValue(scenario.AppName),
				Version:  decodeScenarioValue(scenario.Version),
				Channel:  decodeScenarioValue(scenario.ChannelName),
				Platform: decodeScenarioValue(scenario.Platform),
				Arch:     decodeScenarioValue(scenario.Arch),
				DownloadToken: scenarioDownloadToken(t, decodeScenarioValue(scenario.AppName),
					decodeScenarioValue(scenario.ChannelName)),
			}
			expectedSource := faynosync.SourceAPI
			if scenario.AppName == "public%20testapp" && scenario.Version == "0.0.1.137" && scenario.ChannelName == "nightly" {
				expectedSource = faynosync.SourceEdge
				// The API publishes the CDN copy in the background, so the edge serves it shortly after the response.
				require.Eventually(t, func() bool {
					resp, err := sdkClient.CheckForUpdates(context.Background(), checkOpts)
					return err == nil && resp.Source == faynosync.SourceEdge
				}, 5*time.Second, 50*time.Millisecond)
			}
			sdkResp, err := sdkClient.CheckForUpdates(context.Background(), checkOpts)
			require.NoError(t, err)
			assertSDKMatchesScenario(t, scenario.ExpectedJSON, sdkResp)
			require.Equal(t, expectedSource, sdkResp.Source)
		})
	}
}

func TestUpdateSpecificAppWithCDNPublishFalseToCheckS3ObjectDeleted(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	// Define the route for the update endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/apps/update", func(c *gin.Context) {
		handler.UpdateSpecificApp(c)
	})

	// Create a file to update (you can replace this with a test file path).
	filePaths := []string{"LICENSE", "LICENSE"}
	for _, filePath := range filePaths {
		file, err := os.Open(filePath)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		combinations := []struct {
			ID          string
			AppVersion  string
			ChannelName string
			Published   bool
			Critical    bool
			Platform    string
			Arch        string
			Changelog   string
		}{
			{uploadedAppIDs[0], "0.0.1.137", "nightly", false, true, "universalPlatform", "universalArch", "### Changelog"},
		}

		// Iterate through the combinations and update the file for each combination.
		for _, combo := range combinations {
			w := httptest.NewRecorder()
			// Reset the request body for each iteration.
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			// LICENSE is already stored for this version; re-sending it is rejected with 409
			// (TestUploadRejectsBeforeWriting), so only the metadata is updated here.
			// Create a POST request for the update endpoint with the current combination.
			dataPart, err := writer.CreateFormField("data")
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"id": "%s", "app_name": "public testapp", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "platform": "%s", "arch": "%s", "changelog": "%s"}`, combo.ID, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Platform, combo.Arch, combo.Changelog)
			_, err = dataPart.Write([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}

			// Close the writer to finalize the form
			err = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			// logrus.Infoln("Body: ", body)
			req, err := http.NewRequest("POST", "/apps/update", body)
			if err != nil {
				t.Fatal(err)
			}

			// Set the Content-Type header for multipart/form-data.
			req.Header.Set("Content-Type", writer.FormDataContentType())

			// Set the Authorization header.
			req.Header.Set("Authorization", "Bearer "+authToken)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)
			assert.Equal(t, http.StatusOK, w.Code)

			expected := `{"updatedResult.Updated":true}`
			assert.Equal(t, expected, w.Body.String())

			cdnResponseURL, err := url.Parse(s3Endpoint)
			require.NoError(t, err)
			cdnResponseURL = cdnResponseURL.JoinPath(
				"responses",
				"admin",
				"public testapp",
				combo.ChannelName,
				combo.Platform,
				combo.Arch,
				combo.AppVersion+".json",
			)

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cdnReq, err := http.NewRequestWithContext(ctx, http.MethodGet, cdnResponseURL.String(), nil)
			require.NoError(t, err)
			resp, err := http.DefaultClient.Do(cdnReq)
			require.NoError(t, err)
			defer resp.Body.Close()
			// Providers that keep s3:ListBucket private answer a missing key with 403 instead of 404.
			assert.Contains(t, []int{http.StatusNotFound, http.StatusForbidden}, resp.StatusCode, "CDN response JSON should be deleted after publish=false update: %s", cdnResponseURL.String())
		}
	}
}

// bulkDeleteQuery builds the "?id=a&id=b" form of the delete request.
func bulkDeleteQuery(appIDs []string) string {
	return "/apps/delete?id=" + strings.Join(appIDs, "&id=")
}

func TestMultipleDeleteOfDifferentApps(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	// uploadedAppIDs[0] is a version of "public testapp", the rest belong to
	// "testapp", and one request may only touch a single application.
	req, err := http.NewRequest("DELETE", bulkDeleteQuery([]string{uploadedAppIDs[0], uploadedAppIDs[1]}), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusBadRequest, w.Code)

	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, "all versions must belong to the same application", response["error"])
	assert.ElementsMatch(t, []interface{}{"public testapp", "testapp"}, response["apps"])
}

func TestMultipleDeleteWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	req, err := http.NewRequest("DELETE", bulkDeleteQuery([]string{uploadedAppIDs[1], uploadedAppIDs[2]}), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	expected := fmt.Sprintf(`{"error":"you don't have permission to delete these items","forbidden":["%s","%s"]}`, uploadedAppIDs[1], uploadedAppIDs[2])
	assert.Equal(t, expected, w.Body.String())
}

func TestMultipleDelete(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	// Every version of "testapp" goes away in a single request. The rejected
	// requests above must have left all of them in place.
	publicAppID, testAppIDs := uploadedAppIDs[0], uploadedAppIDs[1:]

	req, err := http.NewRequest("DELETE", bulkDeleteQuery(testAppIDs), nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, float64(len(testAppIDs)), response["deleteSpecificAppResult.DeletedCount"])
	assert.Equal(t, "testapp", response["app_name"])
	assert.Nil(t, response["orphaned_links"])

	deleted, deletedExists := response["deleted"].([]interface{})
	assert.True(t, deletedExists)

	var deletedIDs []string
	for _, item := range deleted {
		version, ok := item.(map[string]interface{})
		assert.True(t, ok)
		deletedIDs = append(deletedIDs, version["id"].(string))
	}
	assert.ElementsMatch(t, testAppIDs, deletedIDs)

	// A single id keeps the original response of this endpoint.
	w = httptest.NewRecorder()
	req, err = http.NewRequest("DELETE", "/apps/delete?id="+publicAppID, nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteSpecificAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestMultipleDeleteWithUpdaters(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	// Iterate over the uploadedAppIDs and send a DELETE request for each ID.
	for _, appID := range uploadedAppIDsWithUpdaters {
		w := httptest.NewRecorder()

		req, err := http.NewRequest("DELETE", "/apps/delete?id="+appID, nil)
		if err != nil {
			t.Fatal(err)
		}

		// Set the Authorization header.
		req.Header.Set("Authorization", "Bearer "+authToken)
		// Serve the request using the Gin router.
		router.ServeHTTP(w, req)

		// Check the response status code for each request.
		assert.Equal(t, http.StatusOK, w.Code)

		expected := `{"deleteSpecificAppResult.DeletedCount":1}`
		assert.Equal(t, expected, w.Body.String())
	}
}

var uploadedAppIDsWithSameExtension []string

func TestMultipleUploadWithSameExtension(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePaths := []string{"testapp.dmg"}
	for _, filePath := range filePaths {
		file, err := os.Open(filePath)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		combinations := []struct {
			AppVersion  string
			ChannelName string
			Published   bool
			Critical    bool
			Platform    string
			Arch        string
		}{
			{"0.0.1.138", "nightly", true, false, "secondPlatform", "secondArch"},
			{"0.0.2.138", "nightly", true, false, "universalPlatform", "secondArch"},
			{"0.0.2.138", "nightly", true, false, "universalPlatform", "universalArch"},
			{"0.0.4.138", "stable", true, true, "universalPlatform", "universalArch"},
			{"0.0.4.138", "stable", true, true, "secondPlatform", "universalArch"},
		}
		logrus.Infof("Initial combinations: %v", combinations)
		// Iterate through the combinations and upload the file for each combination.
		for _, combo := range combinations {
			logrus.Infof("Uploading payload for: %v", combo)
			w := httptest.NewRecorder()
			// Reset the request body for each iteration.
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			part, err := writer.CreateFormFile("file", filepath.Base(filePath))
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(part, file)
			if err != nil {
				t.Fatal(err)
			}
			dataPart, err := writer.CreateFormField("data")
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"app_name": "testapp", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "platform": "%s", "arch": "%s"}`, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Platform, combo.Arch)
			_, err = dataPart.Write([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}

			// Close the writer to finalize the form
			err = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			logrus.Infoln("Payload: ", payload)
			// Create a POST request for the /upload endpoint with the current combination.
			req, err := http.NewRequest("POST", "/upload", body)
			if err != nil {
				t.Fatal(err)
			}

			// Set the Content-Type header for multipart/form-data.
			req.Header.Set("Content-Type", writer.FormDataContentType())

			// Set the Authorization header.
			req.Header.Set("Authorization", "Bearer "+authToken)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, http.StatusOK, w.Code)
			var response map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &response)
			if err != nil {
				t.Fatal(err)
			}

			id, idExists := response["uploadResult.Uploaded"]
			assert.True(t, idExists)

			// Check if the id already exists in the uploadedAppIDsWithSameExtension array
			exists := false
			for _, val := range uploadedAppIDsWithSameExtension {
				if val == id {
					exists = true
					break
				}
			}

			// If id does not exist in the array, append it
			if !exists {
				uploadedAppIDsWithSameExtension = append(uploadedAppIDsWithSameExtension, id.(string))
			}

			assert.True(t, idExists)
			assert.NotEmpty(t, id.(string))
		}
	}
}

func TestCheckVersionWithSameExtensionArtifactsAndDiffPlatformsArchs(t *testing.T) {
	router := gin.Default()
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/checkVersion", func(c *gin.Context) {
		handler.FindLatestVersion(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()

	sdkClient := faynosync.NewClient(faynosync.Config{
		BaseURL: server.URL,
	})

	decodeScenarioValue := func(raw string) string {
		decoded, err := url.QueryUnescape(raw)
		if err != nil {
			return raw
		}
		return decoded
	}
	// Define test scenarios.
	testScenarios := []struct {
		AppName      string
		Version      string
		ChannelName  string
		ExpectedJSON map[string]interface{}
		ExpectedCode int
		Published    bool
		Platform     string
		Arch         string
		TestName     string
		Owner        string
		DeviceID     string
	}{
		{
			AppName:     "testapp",
			Version:     "0.0.1.138",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"update_available": true,
				"critical":         false,
				"update_url_dmg":   fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FsecondArch%2Ftestapp-0.0.2.138.dmg"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "secondArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
			DeviceID:     "device-001",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.1.138",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"update_available": true,
				"critical":         false,
				"update_url_dmg":   fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.2.138.dmg"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
			DeviceID:     "device-002",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.3.138",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"critical":          false,
				"possible_rollback": true,
				"update_available":  false,
				"update_url_dmg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2Ftestapp-0.0.1.138.dmg"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "secondPlatform",
			Arch:         "secondArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
			DeviceID:     "device-003",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.3.138",
			ChannelName: "stable",
			ExpectedJSON: map[string]interface{}{
				"update_available": true,
				"critical":         true,
				"update_url_dmg":   fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FuniversalPlatform%2FuniversalArch%2Ftestapp-0.0.4.138.dmg"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "universalPlatform",
			Arch:         "universalArch",
			TestName:     "StableUpdateAvailable",
			Owner:        "admin",
			DeviceID:     "device-004",
		},
		{
			AppName:     "testapp",
			Version:     "0.0.3.138",
			ChannelName: "stable",
			ExpectedJSON: map[string]interface{}{
				"update_available": true,
				"critical":         true,
				"update_url_dmg":   fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "testapp-admin%2Fstable%2FsecondPlatform%2FuniversalArch%2Ftestapp-0.0.4.138.dmg"),
			},
			ExpectedCode: http.StatusOK,
			// Published:    false,
			Platform: "secondPlatform",
			Arch:     "universalArch",
			TestName: "StableUpdateAvailable",
			Owner:    "admin",
			DeviceID: "device-005",
		},
	}

	for _, scenario := range testScenarios {
		t.Run(scenario.TestName, func(t *testing.T) {
			w := httptest.NewRecorder()

			// Create a GET request for checking the version.
			req, err := http.NewRequest("GET", fmt.Sprintf("/checkVersion?app_name=%s&version=%s&channel=%s&platform=%s&arch=%s&owner=%s", scenario.AppName, scenario.Version, scenario.ChannelName, scenario.Platform, scenario.Arch, scenario.Owner), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(utils.DownloadTokenHeader, testappDownloadToken(t, scenario.ChannelName))
			req.Header.Set("X-Device-ID", scenario.DeviceID)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, scenario.ExpectedCode, w.Code)

			var actual map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &actual)
			if err != nil {
				t.Fatal(err)
			}

			// Compare the response with the expected values.
			assert.Equal(t, scenario.ExpectedJSON, actual)
			sdkResp, err := sdkClient.CheckForUpdates(
				context.Background(),
				faynosync.CheckOptions{
					Owner:    decodeScenarioValue(scenario.Owner),
					AppName:  decodeScenarioValue(scenario.AppName),
					Version:  decodeScenarioValue(scenario.Version),
					Channel:  decodeScenarioValue(scenario.ChannelName),
					Platform: decodeScenarioValue(scenario.Platform),
					Arch:     decodeScenarioValue(scenario.Arch),
					DeviceID: decodeScenarioValue(scenario.DeviceID),
					DownloadToken: scenarioDownloadToken(t, decodeScenarioValue(scenario.AppName),
						decodeScenarioValue(scenario.ChannelName)),
				},
			)
			require.NoError(t, err)
			assertSDKMatchesScenario(t, scenario.ExpectedJSON, sdkResp)
		})
	}
}

func TestTelemetryWithVariousParams(t *testing.T) {
	if !viper.GetBool("ENABLE_TELEMETRY") || redisClient == nil {
		t.Skip("telemetry integration tests require ENABLE_TELEMETRY=true and Redis connection")
	}

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/telemetry", func(c *gin.Context) {
		handler.GetTelemetry(c)
	})
	endDate := time.Now().UTC().Truncate(24 * time.Hour)
	startDate := endDate.AddDate(0, 0, -7)
	dateRange, dailyStats := generateDateRangeAndStats(startDate, 8)
	scenarios := []struct {
		Name         string
		QueryParams  string
		ExpectedCode int
		ExpectedJSON map[string]interface{}
	}{
		{
			Name:         "Nightly universalPlatform + secondArch",
			QueryParams:  "range=week&apps=testapp&channels=nightly&platforms=universalPlatform&architectures=secondArch",
			ExpectedCode: http.StatusOK,
			ExpectedJSON: map[string]interface{}{
				"date":       startDate.Format("2006-01-02"),
				"date_range": dateRange,
				"admin":      "admin",
				"summary": map[string]interface{}{
					"total_requests":               float64(10),
					"unique_clients":               float64(1),
					"clients_using_latest_version": float64(0),
					"clients_outdated":             float64(1),
					"total_active_apps":            float64(1),
					"active_apps":                  []interface{}{map[string]interface{}{"app_name": "testapp", "unique_clients": float64(1)}},
				},
				"versions": map[string]interface{}{
					"used_versions_count": float64(1),
					"known_versions": []interface{}{
						"0.0.1.138", "0.0.3.138",
					},
					"usage": []interface{}{
						map[string]interface{}{
							"version":      "0.0.1.138",
							"client_count": float64(1),
						},
					},
				},
				"platforms": []interface{}{
					map[string]interface{}{
						"platform":     "universalPlatform",
						"client_count": float64(1),
					},
				},
				"architectures": []interface{}{
					map[string]interface{}{
						"arch":         "secondArch",
						"client_count": float64(1),
					},
				},
				"channels": []interface{}{
					map[string]interface{}{
						"channel":      "nightly",
						"client_count": float64(1),
					},
				},
				"daily_stats": []interface{}{
					map[string]interface{}{"date": dailyStats[0], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[1], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[2], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[3], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[4], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[5], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[6], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[7], "total_requests": float64(10), "unique_clients": float64(1), "clients_using_latest_version": float64(0), "clients_outdated": float64(1)},
				},
			},
		},

		{
			Name:         "Nightly universalPlatform + universalArch",
			QueryParams:  "range=week&apps=testapp&channels=nightly&platforms=universalPlatform&architectures=universalArch",
			ExpectedCode: http.StatusOK,
			ExpectedJSON: map[string]interface{}{
				"date":       startDate.Format("2006-01-02"),
				"date_range": dateRange,
				"admin":      "admin",
				"summary": map[string]interface{}{
					"total_requests":               float64(10),
					"unique_clients":               float64(1),
					"clients_using_latest_version": float64(0),
					"clients_outdated":             float64(1),
					"total_active_apps":            float64(1),
					"active_apps":                  []interface{}{map[string]interface{}{"app_name": "testapp", "unique_clients": float64(1)}},
				},
				"versions": map[string]interface{}{
					"used_versions_count": float64(1),
					"known_versions": []interface{}{
						"0.0.1.138", "0.0.3.138",
					},
					"usage": []interface{}{
						map[string]interface{}{
							"version":      "0.0.1.138",
							"client_count": float64(1),
						},
					},
				},
				"platforms": []interface{}{
					map[string]interface{}{
						"platform":     "universalPlatform",
						"client_count": float64(1),
					},
				},
				"architectures": []interface{}{
					map[string]interface{}{
						"arch":         "universalArch",
						"client_count": float64(1),
					},
				},
				"channels": []interface{}{
					map[string]interface{}{
						"channel":      "nightly",
						"client_count": float64(1),
					},
				},
				"daily_stats": []interface{}{
					map[string]interface{}{"date": dailyStats[0], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[1], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[2], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[3], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[4], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[5], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[6], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[7], "total_requests": float64(10), "unique_clients": float64(1), "clients_using_latest_version": float64(0), "clients_outdated": float64(1)},
				},
			},
		},
		{
			Name:         "Stable secondPlatform + universalArch",
			QueryParams:  "range=week&apps=testapp&channels=stable&platforms=secondPlatform&architectures=universalArch",
			ExpectedCode: http.StatusOK,
			ExpectedJSON: map[string]interface{}{
				"date":       startDate.Format("2006-01-02"),
				"date_range": dateRange,
				"admin":      "admin",
				"summary": map[string]interface{}{
					"total_requests":               float64(10),
					"unique_clients":               float64(1),
					"clients_using_latest_version": float64(0),
					"clients_outdated":             float64(1),
					"total_active_apps":            float64(1),
					"active_apps":                  []interface{}{map[string]interface{}{"app_name": "testapp", "unique_clients": float64(1)}},
				},
				"versions": map[string]interface{}{
					"used_versions_count": float64(1),
					"known_versions": []interface{}{
						"0.0.1.138", "0.0.3.138",
					},
					"usage": []interface{}{
						map[string]interface{}{
							"version":      "0.0.3.138",
							"client_count": float64(1),
						},
					},
				},
				"platforms": []interface{}{
					map[string]interface{}{
						"platform":     "secondPlatform",
						"client_count": float64(1),
					},
				},
				"architectures": []interface{}{
					map[string]interface{}{
						"arch":         "universalArch",
						"client_count": float64(1),
					},
				},
				"channels": []interface{}{
					map[string]interface{}{
						"channel":      "stable",
						"client_count": float64(1),
					},
				},
				"daily_stats": []interface{}{
					map[string]interface{}{"date": dailyStats[0], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[1], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[2], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[3], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[4], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[5], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[6], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[7], "total_requests": float64(10), "unique_clients": float64(1), "clients_using_latest_version": float64(0), "clients_outdated": float64(1)},
				},
			},
		},
		{
			Name:         "Newer version — stable universal",
			QueryParams:  "range=week&apps=testapp&channels=stable&platforms=universalPlatform&architectures=universalArch",
			ExpectedCode: http.StatusOK,
			ExpectedJSON: map[string]interface{}{
				"date":       startDate.Format("2006-01-02"),
				"date_range": dateRange,
				"admin":      "admin",
				"summary": map[string]interface{}{
					"total_requests":               float64(10),
					"unique_clients":               float64(1),
					"clients_using_latest_version": float64(0),
					"clients_outdated":             float64(1),
					"total_active_apps":            float64(1),
					"active_apps":                  []interface{}{map[string]interface{}{"app_name": "testapp", "unique_clients": float64(1)}},
				},
				"versions": map[string]interface{}{
					"used_versions_count": float64(1),
					"known_versions": []interface{}{
						"0.0.1.138", "0.0.3.138",
					},
					"usage": []interface{}{
						map[string]interface{}{
							"version":      "0.0.3.138",
							"client_count": float64(1),
						},
					},
				},
				"platforms": []interface{}{
					map[string]interface{}{
						"platform":     "universalPlatform",
						"client_count": float64(1),
					},
				},
				"architectures": []interface{}{
					map[string]interface{}{
						"arch":         "universalArch",
						"client_count": float64(1),
					},
				},
				"channels": []interface{}{
					map[string]interface{}{
						"channel":      "stable",
						"client_count": float64(1),
					},
				},
				"daily_stats": []interface{}{
					map[string]interface{}{"date": dailyStats[0], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[1], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[2], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[3], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[4], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[5], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[6], "total_requests": float64(0), "unique_clients": float64(0), "clients_using_latest_version": float64(0), "clients_outdated": float64(0)},
					map[string]interface{}{"date": dailyStats[7], "total_requests": float64(10), "unique_clients": float64(1), "clients_using_latest_version": float64(0), "clients_outdated": float64(1)},
				},
			},
		},
	}

	for _, s := range scenarios {
		t.Run(s.Name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req, err := http.NewRequest("GET", "/telemetry?"+s.QueryParams, nil)
			if err != nil {
				t.Fatal(err)
			}

			req.Header.Set("Authorization", "Bearer "+authToken)
			router.ServeHTTP(w, req)

			assert.Equal(t, s.ExpectedCode, w.Code)

			var actual map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &actual)
			if err != nil {
				t.Fatalf("failed to parse response JSON: %v\nBody: %s", err, w.Body.String())
			}

			assert.Equal(t, s.ExpectedJSON, actual)
		})
	}

	t.Run("Deduplicates repeated client IDs across week and month ranges", func(t *testing.T) {
		if !viper.GetBool("ENABLE_TELEMETRY") || redisClient == nil {
			t.Skip("redis telemetry backend is not configured")
		}
		ctx := context.Background()
		dedupApp := fmt.Sprintf("testapp-dedup-%d", time.Now().UTC().UnixNano())
		dedupClientID := "dedup-client-001"
		dedupVersion := "9.9.9"
		dateA := startDate.AddDate(0, 0, 1).Format("2006-01-02")
		dateB := startDate.AddDate(0, 0, 2).Format("2006-01-02")

		baseKey := fmt.Sprintf("stats:admin:%s", dedupApp)
		seededKeys := []string{
			fmt.Sprintf("%s:requests:%s", baseKey, dateA),
			fmt.Sprintf("%s:requests:%s", baseKey, dateB),
			fmt.Sprintf("%s:unique_clients:%s", baseKey, dateA),
			fmt.Sprintf("%s:unique_clients:%s", baseKey, dateB),
			fmt.Sprintf("%s:clients_using_latest_version:%s", baseKey, dateA),
			fmt.Sprintf("%s:clients_using_latest_version:%s", baseKey, dateB),
			fmt.Sprintf("%s:clients_outdated:%s", baseKey, dateA),
			fmt.Sprintf("%s:clients_outdated:%s", baseKey, dateB),
			fmt.Sprintf("%s:version_usage:%s:%s", baseKey, dateA, dedupVersion),
			fmt.Sprintf("%s:version_usage:%s:%s", baseKey, dateB, dedupVersion),
			fmt.Sprintf("%s:known_versions", baseKey),
		}

		t.Cleanup(func() {
			if len(seededKeys) > 0 {
				_ = redisClient.Del(ctx, seededKeys...).Err()
			}
		})

		assert.NoError(t, redisClient.Set(ctx, seededKeys[0], 3, 0).Err())
		assert.NoError(t, redisClient.Set(ctx, seededKeys[1], 2, 0).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[2], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[3], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[4], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[5], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[6], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[7], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[8], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[9], dedupClientID).Err())
		assert.NoError(t, redisClient.SAdd(ctx, seededKeys[10], dedupVersion).Err())

		queryScenarios := []string{
			fmt.Sprintf("range=week&apps=%s", dedupApp),
			fmt.Sprintf("range=month&apps=%s", dedupApp),
		}

		for _, query := range queryScenarios {
			w := httptest.NewRecorder()
			req, err := http.NewRequest("GET", "/telemetry?"+query, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+authToken)
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusOK, w.Code)

			var actual map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &actual)
			if err != nil {
				t.Fatalf("failed to parse response JSON: %v\nBody: %s", err, w.Body.String())
			}

			summary, ok := actual["summary"].(map[string]interface{})
			if !ok {
				t.Fatalf("summary is missing or invalid: %v", actual["summary"])
			}

			assert.Equal(t, float64(5), summary["total_requests"])
			assert.Equal(t, float64(1), summary["unique_clients"])
			assert.Equal(t, float64(1), summary["clients_using_latest_version"])
			assert.Equal(t, float64(1), summary["clients_outdated"])
			assert.Equal(t, float64(1), summary["total_active_apps"])

			versions, ok := actual["versions"].(map[string]interface{})
			if !ok {
				t.Fatalf("versions is missing or invalid: %v", actual["versions"])
			}

			assert.Equal(t, float64(1), versions["used_versions_count"])
			usage, ok := versions["usage"].([]interface{})
			if !ok || len(usage) != 1 {
				t.Fatalf("versions.usage is invalid: %v", versions["usage"])
			}
			usageEntry, ok := usage[0].(map[string]interface{})
			if !ok {
				t.Fatalf("versions.usage[0] is invalid: %v", usage[0])
			}
			assert.Equal(t, dedupVersion, usageEntry["version"])
			assert.Equal(t, float64(1), usageEntry["client_count"])
		}
	})
}

func TestTelemetryLuaEmitsArchAndChannelKeys(t *testing.T) {
	if !viper.GetBool("ENABLE_TELEMETRY") || redisClient == nil {
		t.Skip("redis telemetry backend is not configured")
	}

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	appHandler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/telemetry", func(c *gin.Context) {
		appHandler.GetTelemetry(c)
	})

	ctx := context.Background()
	admin := "admin"
	testApp := fmt.Sprintf("telemetry-raw-keys-%d", time.Now().UTC().UnixNano())
	clientID := "lua-key-client-1"
	testDate := time.Now().UTC().Format("2006-01-02")
	baseKey := fmt.Sprintf("stats:%s:%s", admin, testApp)

	keysToCleanup := []string{
		fmt.Sprintf("%s:requests:%s", baseKey, testDate),
		fmt.Sprintf("%s:unique_clients:%s", baseKey, testDate),
		fmt.Sprintf("%s:architectures:%s:arm64", baseKey, testDate),
		fmt.Sprintf("%s:channels:%s:stable", baseKey, testDate),
	}
	t.Cleanup(func() {
		_ = redisClient.Del(ctx, keysToCleanup...).Err()
	})

	assert.NoError(t, redisClient.Set(ctx, keysToCleanup[0], 1, 0).Err())
	assert.NoError(t, redisClient.SAdd(ctx, keysToCleanup[1], clientID).Err())
	assert.NoError(t, redisClient.SAdd(ctx, keysToCleanup[2], clientID).Err())
	assert.NoError(t, redisClient.SAdd(ctx, keysToCleanup[3], clientID).Err())

	w := httptest.NewRecorder()
	req, err := http.NewRequest("GET", fmt.Sprintf("/telemetry?date=%s&apps=%s", testDate, testApp), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+authToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var result map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatalf("failed to parse telemetry response: %v\nBody: %s", err, w.Body.String())
	}

	architectures, ok := result["architectures"].([]interface{})
	if !ok || len(architectures) != 1 {
		t.Fatalf("unexpected architectures payload: %v", result["architectures"])
	}
	archEntry, ok := architectures[0].(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected architectures[0] payload: %v", architectures[0])
	}
	assert.Equal(t, "arm64", archEntry["arch"])
	_, hasArchPlatformKey := archEntry["platform"]
	assert.False(t, hasArchPlatformKey)

	channels, ok := result["channels"].([]interface{})
	if !ok || len(channels) != 1 {
		t.Fatalf("unexpected channels payload: %v", result["channels"])
	}
	channelEntry, ok := channels[0].(map[string]interface{})
	if !ok {
		t.Fatalf("unexpected channels[0] payload: %v", channels[0])
	}
	assert.Equal(t, "stable", channelEntry["channel"])
	_, hasChannelPlatformKey := channelEntry["platform"]
	assert.False(t, hasChannelPlatformKey)
}

func TestTelemetryBeaconUsesAllowListAndExistingRedisKeys(t *testing.T) {
	if !viper.GetBool("ENABLE_TELEMETRY") || redisClient == nil {
		t.Skip("redis telemetry backend is not configured")
	}

	ctx := context.Background()
	owner := fmt.Sprintf("beacon-owner-%d", time.Now().UTC().UnixNano())
	appName := "beaconapp"
	channel := "stable"
	platform := "darwin"
	arch := "arm64"
	version := "1.2.3"
	dateStr := time.Now().UTC().Format("2006-01-02")
	baseKey := fmt.Sprintf("stats:%s:%s", owner, appName)
	keysToCleanup := []string{
		fmt.Sprintf("%s:requests:%s", baseKey, dateStr),
		fmt.Sprintf("%s:unique_clients:%s", baseKey, dateStr),
		fmt.Sprintf("%s:channels:%s:%s", baseKey, dateStr, channel),
		fmt.Sprintf("%s:platforms:%s:%s", baseKey, dateStr, platform),
		fmt.Sprintf("%s:architectures:%s:%s", baseKey, dateStr, arch),
		fmt.Sprintf("%s:known_versions", baseKey),
		fmt.Sprintf("%s:version_usage:%s:%s", baseKey, dateStr, version),
		fmt.Sprintf("%s:clients_using_latest_version:%s", baseKey, dateStr),
		fmt.Sprintf("%s:clients_outdated:%s", baseKey, dateStr),
	}

	metaCollection := mongoDatabase.Collection("apps_meta")
	appsCollection := mongoDatabase.Collection("apps")
	t.Cleanup(func() {
		_, _ = metaCollection.DeleteMany(ctx, bson.M{"owner": owner})
		_, _ = appsCollection.DeleteMany(ctx, bson.M{"owner": owner})
		_ = redisClient.Del(ctx, keysToCleanup...).Err()
	})
	_ = redisClient.Del(ctx, keysToCleanup...).Err()
	_, _ = metaCollection.DeleteMany(ctx, bson.M{"owner": owner})
	_, _ = appsCollection.DeleteMany(ctx, bson.M{"owner": owner})

	appID := primitive.NewObjectID()
	channelID := primitive.NewObjectID()
	platformID := primitive.NewObjectID()
	archID := primitive.NewObjectID()
	now := primitive.NewDateTimeFromTime(time.Now().UTC())

	_, err := metaCollection.InsertMany(ctx, []interface{}{
		bson.M{"_id": appID, "app_name": appName, "owner": owner, "updated_at": now},
		bson.M{"_id": channelID, "channel_name": channel, "owner": owner, "updated_at": now},
		bson.M{"_id": platformID, "platform_name": platform, "owner": owner, "updated_at": now},
		bson.M{"_id": archID, "arch_id": arch, "owner": owner, "updated_at": now},
	})
	require.NoError(t, err)

	_, err = appsCollection.InsertOne(ctx, bson.M{
		"_id":        primitive.NewObjectID(),
		"app_id":     appID,
		"version":    version,
		"channel_id": channelID,
		"published":  true,
		"owner":      owner,
		"artifacts": []bson.M{
			{"platform": platformID, "arch": archID, "package": ".zip", "link": "https://example.com/beacon.zip"},
		},
		"updated_at": now,
	})
	require.NoError(t, err)
	require.NoError(t, info.ReloadTelemetryAllowList(ctx, mongoDatabase))

	router := gin.Default()
	appHandler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/telemetry/beacon", func(c *gin.Context) {
		appHandler.TelemetryBeacon(c)
	})

	validQuery := fmt.Sprintf(
		"/telemetry/beacon?owner=%s&app_name=%s&version=%s&channel=%s&platform=%s&arch=%s",
		url.QueryEscape(owner),
		url.QueryEscape(appName),
		url.QueryEscape(version),
		url.QueryEscape(channel),
		url.QueryEscape(platform),
		url.QueryEscape(arch),
	)

	w := httptest.NewRecorder()
	req, err := http.NewRequest("GET", validQuery+"&is_latest=true", nil)
	require.NoError(t, err)
	req.Header.Set("X-Device-ID", "beacon-device-latest")
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNoContent, w.Code)

	requestCount, err := redisClient.Get(ctx, keysToCleanup[0]).Int()
	require.NoError(t, err)
	assert.Equal(t, 1, requestCount)
	assert.Equal(t, int64(1), redisClient.SCard(ctx, keysToCleanup[1]).Val())
	assert.Equal(t, int64(1), redisClient.SCard(ctx, keysToCleanup[2]).Val())
	assert.Equal(t, int64(1), redisClient.SCard(ctx, keysToCleanup[3]).Val())
	assert.Equal(t, int64(1), redisClient.SCard(ctx, keysToCleanup[4]).Val())
	assert.Equal(t, int64(1), redisClient.SCard(ctx, keysToCleanup[6]).Val())
	assert.Equal(t, int64(1), redisClient.SCard(ctx, keysToCleanup[7]).Val())
	assert.Equal(t, int64(0), redisClient.SCard(ctx, keysToCleanup[8]).Val())

	w = httptest.NewRecorder()
	req, err = http.NewRequest("GET", validQuery+"&is_latest=false", nil)
	require.NoError(t, err)
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNoContent, w.Code)
	requestCountAfterMissingDeviceID, err := redisClient.Get(ctx, keysToCleanup[0]).Int()
	require.NoError(t, err)
	assert.Equal(t, 1, requestCountAfterMissingDeviceID)

	w = httptest.NewRecorder()
	req, err = http.NewRequest("GET", validQuery, nil)
	require.NoError(t, err)
	req.Header.Set("X-Device-ID", "beacon-device-unknown-latest")
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNoContent, w.Code)
	assert.False(t, redisClient.SIsMember(ctx, keysToCleanup[7], "beacon-device-unknown-latest").Val())
	assert.False(t, redisClient.SIsMember(ctx, keysToCleanup[8], "beacon-device-unknown-latest").Val())

	noVersionQuery := fmt.Sprintf(
		"/telemetry/beacon?owner=%s&app_name=%s&channel=%s&platform=%s&arch=%s",
		url.QueryEscape(owner),
		url.QueryEscape(appName),
		url.QueryEscape(channel),
		url.QueryEscape(platform),
		url.QueryEscape(arch),
	)

	w = httptest.NewRecorder()
	req, err = http.NewRequest("GET", noVersionQuery+"&is_latest=false", nil)
	require.NoError(t, err)
	req.Header.Set("X-Device-ID", "beacon-device-outdated-no-version")
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNoContent, w.Code)
	assert.False(t, redisClient.SIsMember(ctx, keysToCleanup[6], "beacon-device-outdated-no-version").Val())
	assert.True(t, redisClient.SIsMember(ctx, keysToCleanup[8], "beacon-device-outdated-no-version").Val())

	w = httptest.NewRecorder()
	req, err = http.NewRequest("GET", strings.Replace(validQuery, "arch=arm64", "arch=x64", 1)+"&is_latest=false", nil)
	require.NoError(t, err)
	req.Header.Set("X-Device-ID", "beacon-device-invalid")
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNoContent, w.Code)

	requestCountAfterInvalid, err := redisClient.Get(ctx, keysToCleanup[0]).Int()
	require.NoError(t, err)
	assert.Equal(t, 3, requestCountAfterInvalid)
	assert.False(t, redisClient.SIsMember(ctx, keysToCleanup[8], "beacon-device-invalid").Val())
}

func TestListAppsWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/app/list", func(c *gin.Context) {
		handler.ListApps(c)
	})

	// Create a POST request for the /app/list endpoint.
	req, err := http.NewRequest("GET", "/app/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"apps":null}`
	assert.Equal(t, expected, w.Body.String())
}
func TestListChannelsWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/channel/list", func(c *gin.Context) {
		handler.ListChannels(c)
	})

	// Create a POST request for the /channel/list endpoint.
	req, err := http.NewRequest("GET", "/channel/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"channels":null}`
	assert.Equal(t, expected, w.Body.String())
}

func TestListPlatformsWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/platform/list", func(c *gin.Context) {
		handler.ListPlatforms(c)
	})

	// Create a POST request for the /platform/list endpoint.
	req, err := http.NewRequest("GET", "/platform/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"platforms":null}`
	assert.Equal(t, expected, w.Body.String())
}

func TestListArchsWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /arch/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/arch/list", func(c *gin.Context) {
		handler.ListArchs(c)
	})

	// Create a POST request for the /arch/list endpoint.
	req, err := http.NewRequest("GET", "/arch/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"archs":null}`
	assert.Equal(t, expected, w.Body.String())
}

func TestUpdateAppWithSecondUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/update", func(c *gin.Context) {
		handler.UpdateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"id": "%s", "app":"newApp"}`, idTestappApp)
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/update endpoint
	req, err := http.NewRequest("POST", "/app/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected status %d; got %d", http.StatusNotFound, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"app_name not found in apps_meta collection"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestUpdateChannelWithSecondUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/update", func(c *gin.Context) {
		handler.UpdateChannel(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s",
		"channel": "unstable"
	}`, idStableChannel)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/update endpoint
	req, err := http.NewRequest("POST", "/channel/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 500 Internal Server Error)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d; got %d", http.StatusInternalServerError, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"you don't have permission to update this channel"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestUpdatePlatformWithSecondUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s",
		"platform": "newPlatform",
		"updaters": [
			{ "type": "manual", "default": true }
		]
	}`, platformId)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d; got %d", http.StatusInternalServerError, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"you don't have permission to update this platform"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestUpdateArchWithSecondUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /arch/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/update", func(c *gin.Context) {
		handler.UpdateArch(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s",
		"arch": "newArch"
	}`, archId)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /arch/update endpoint
	req, err := http.NewRequest("POST", "/arch/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected status %d; got %d", http.StatusInternalServerError, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"you don't have permission to update this arch"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestMultipleDeleteWithSameExtensionArtifactsAndDiffPlatformsArchsWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	// Iterate over the uploadedAppIDsWithSameExtension and send a DELETE request for each ID.
	for _, appID := range uploadedAppIDsWithSameExtension {
		w := httptest.NewRecorder()

		req, err := http.NewRequest("DELETE", "/apps/delete?id="+appID, nil)
		if err != nil {
			t.Fatal(err)
		}

		// Set the Authorization header.
		req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
		// Serve the request using the Gin router.
		router.ServeHTTP(w, req)

		// Check the response status code for each request.
		assert.Equal(t, http.StatusInternalServerError, w.Code)

		expected := `{"details":"you don't have permission to delete this item","error":"failed to delete specific version of app"}`
		assert.Equal(t, expected, w.Body.String())
	}
}

func TestDeleteNightlyChannelWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/channel/delete", func(c *gin.Context) {
		handler.DeleteChannel(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/channel/delete?id="+idNightlyChannel, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	expected := `{"details":"you don't have permission to delete this channel","error":"failed to delete channel"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeletePlatformWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /platform/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+platformId, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	expected := `{"details":"you don't have permission to delete this platform","error":"failed to delete platform"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteArchWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /arch/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/arch/delete", func(c *gin.Context) {
		handler.DeleteArch(c)
	})

	// Create a DELETE request for the /arch/delete endpoint.
	req, err := http.NewRequest("DELETE", "/arch/delete?id="+archId, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	expected := `{"details":"you don't have permission to delete this arch","error":"failed to delete arch"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteAppMetaWithSecondUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/app/delete", func(c *gin.Context) {
		handler.DeleteApp(c)
	})

	// Create a DELETE request for the /app/delete endpoint.
	req, err := http.NewRequest("DELETE", "/app/delete?id="+idTestappApp, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	expected := `{"details":"you don't have permission to delete this app","error":"failed to delete app"}`
	assert.Equal(t, expected, w.Body.String())
}
func TestMultipleDeleteWithSameExtensionArtifactsAndDiffPlatformsArchs(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	// Iterate over the uploadedAppIDsWithSameExtension and send a DELETE request for each ID.
	for _, appID := range uploadedAppIDsWithSameExtension {
		w := httptest.NewRecorder()

		req, err := http.NewRequest("DELETE", "/apps/delete?id="+appID, nil)
		if err != nil {
			t.Fatal(err)
		}

		// Set the Authorization header.
		req.Header.Set("Authorization", "Bearer "+authToken)
		// Serve the request using the Gin router.
		router.ServeHTTP(w, req)

		// Check the response status code for each request.
		assert.Equal(t, http.StatusOK, w.Code)

		expected := `{"deleteSpecificAppResult.DeletedCount":1}`
		assert.Equal(t, expected, w.Body.String())
	}
}

func TestCreateTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/user/create", utils.AuthMiddleware(mongoDatabase), utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		handler.CreateTeamUser(c)
	})

	type Permissions struct {
		Create   bool     `json:"create"`
		Delete   bool     `json:"delete"`
		Edit     bool     `json:"edit"`
		Download bool     `json:"download,omitempty"`
		Upload   bool     `json:"upload,omitempty"`
		Allowed  []string `json:"allowed"`
	}

	type Payload struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		Permissions struct {
			Apps      Permissions `json:"apps"`
			Channels  Permissions `json:"channels"`
			Platforms Permissions `json:"platforms"`
			Archs     Permissions `json:"archs"`
		} `json:"permissions"`
	}

	payload := Payload{
		Username: "teamuser1",
		Password: "password123",
	}
	// It's unclear why, but if we pass a plain string in the array, everything works as expected. However, if we pass a variable containing a string value, it still exists throughout the process, but ends up being added to the database as an empty value.
	// There were many attempts to construct the request body using Sprintf, with new variables, or fetching the ID during the test — nothing helped.
	// The behavior is very strange. It seems that passing two identical values resolves the issue.
	// This has nothing to do with the application code — only one element from the array gets added to the database, so this quirk appears to relate specifically to the testing process.

	payload.Permissions.Apps = Permissions{
		Create: true, Delete: false, Edit: false, Download: true, Upload: false,
		Allowed: []string{idTestappApp, idTestappApp},
	}
	payload.Permissions.Channels = Permissions{
		Create: true, Delete: false, Edit: false,
		Allowed: []string{idStableChannel, idStableChannel},
	}
	payload.Permissions.Platforms = Permissions{
		Create: true, Delete: false, Edit: false,
		Allowed: []string{platformId, platformId},
	}
	payload.Permissions.Archs = Permissions{
		Create: true, Delete: false, Edit: false,
		Allowed: []string{archId, archId},
	}

	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		log.Fatal(err)
	}
	jsonString := string(jsonBytes)

	fmt.Println("payload", jsonString)
	req, err := http.NewRequest("POST", "/user/create", bytes.NewBufferString(jsonString))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"message":"Team user created successfully"}`
	assert.Equal(t, expected, w.Body.String())
}

// TestTeamUserLogin tests logging in as the team user

var teamUserToken string

func TestTeamUserLogin(t *testing.T) {
	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/login", func(c *gin.Context) {
		handler.Login(c)
	})

	// Create a JSON payload for the request
	payload := `{"username": "teamuser1", "password": "password123"}`

	req, err := http.NewRequest("POST", "/login", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check that the "token" key exists in the response.
	token, tokenExists := response["token"]
	assert.True(t, tokenExists)

	// Store the team user token for later tests
	var ok bool
	teamUserToken, ok = token.(string)
	require.True(t, ok, w.Body.String())

	// Check that the teamUserToken variable has been set
	assert.NotEmpty(t, teamUserToken)
}

func TestListReportKeysTeamUserPermissionDenied(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/report-keys/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.ListReportKeys(c)
	})

	req, err := http.NewRequest("GET", "/report-keys/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	router.ServeHTTP(w, req)
	logrus.Infoln("w.Body.String()", w.Body.String())
	assert.Equal(t, http.StatusForbidden, w.Code)
	expected := `{"error":"Permission denied"}`
	assert.Equal(t, expected, w.Body.String())
}

var uploadedTeamApp string

func TestFailedUploadAppUsingTeamUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", utils.CheckPermission(utils.PermissionUpload, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePath := "LICENSE"
	file, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	// Create a multipart/form-data request with the file.
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(part, file)
	if err != nil {
		t.Fatal(err)
	}
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app_name": "testapp", "version": "0.0.1.137", "channel": "stable", "platform": "universalPlatform", "arch": "universalArch"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request for the /upload endpoint.
	req, err := http.NewRequest("POST", "/upload", body)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Content-Type header for multipart/form-data.
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	// Check the response status code (expecting 500).
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"Permission denied"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())

}

func TestFailedUpdateAppUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.UpdateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"id": "%s", "app":"newApp"}`, idTestappApp)
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/update endpoint
	req, err := http.NewRequest("POST", "/app/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 400).
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"Permission denied"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestFailedUpdateChannelUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceChannels, mongoDatabase), func(c *gin.Context) {
		handler.UpdateChannel(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"channel":"newChannel"
	}`, idStableChannel)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/update endpoint
	req, err := http.NewRequest("POST", "/channel/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 403).
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"Permission denied"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestFailedUpdatePlatformUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourcePlatforms, mongoDatabase), func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"platform":"newPlatform"
	}`, platformId)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 403).
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"Permission denied"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestFailedUpdateArchUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /arch/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceArchs, mongoDatabase), func(c *gin.Context) {
		handler.UpdateArch(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"arch":"newArch"
	}`, archId)

	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /arch/update endpoint
	req, err := http.NewRequest("POST", "/arch/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 403).
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"Permission denied"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}
func TestListAppsUsingTeamUserBeforeCreate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/app/list", func(c *gin.Context) {
		handler.ListApps(c)
	})

	// Create a GET request for the /app/list endpoint.
	req, err := http.NewRequest("GET", "/app/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type AppInfo struct {
		ID         string `json:"ID"`
		AppName    string `json:"AppName"`
		Updated_at string `json:"Updated_at"`
		Reports    bool   `json:"Reports"`
		Tuf        bool   `json:"Tuf"`
	}
	type AppResponse struct {
		Apps []AppInfo `json:"apps"`
	}

	expected := []AppInfo{
		{
			AppName: "testapp",
			Reports: true,
			Tuf:     true,
		},
	}
	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	// Verify that we received exactly one app
	assert.Equal(t, 1, len(actual.Apps), "Expected exactly one app in the response")
	// Compare the relevant fields (AppName) for each item in the response.
	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Apps[i].AppName)
		assert.Equal(t, expectedApp.Reports, actual.Apps[i].Reports)
		assert.Equal(t, expectedApp.Tuf, actual.Apps[i].Tuf)
	}
}

func TestListChannelsUsingTeamUserBeforeCreate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/channel/list", func(c *gin.Context) {
		handler.ListChannels(c)
	})

	// Create a POST request for the /channel/list endpoint.
	req, err := http.NewRequest("GET", "/channel/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type ChannelInfo struct {
		ID          string `json:"ID"`
		ChannelName string `json:"ChannelName"`
		Updated_at  string `json:"Updated_at"`
	}
	type ChannelResponse struct {
		Channels []ChannelInfo `json:"channels"`
	}

	expected := []ChannelInfo{
		{
			ChannelName: "stable",
		},
	}
	var actual ChannelResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Verify that we received exactly one channel
	assert.Equal(t, 1, len(actual.Channels), "Expected exactly one channel in the response")

	// Compare the relevant fields (ChannelName) for each item in the response.
	for i, expectedChannel := range expected {
		assert.Equal(t, expectedChannel.ChannelName, actual.Channels[i].ChannelName)
	}
}

func TestListPlatformsUsingTeamUserBeforeCreate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/platform/list", func(c *gin.Context) {
		handler.ListPlatforms(c)
	})

	// Create a POST request for the /platform/list endpoint.
	req, err := http.NewRequest("GET", "/platform/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type PlatformInfo struct {
		ID           string `json:"ID"`
		PlatformName string `json:"PlatformName"`
		Updated_at   string `json:"Updated_at"`
	}
	type PlatformResponse struct {
		Platforms []PlatformInfo `json:"platforms"`
	}

	expected := []PlatformInfo{
		{
			PlatformName: "universalPlatform",
		},
	}
	var actual PlatformResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	// Verify that we received exactly one platform
	assert.Equal(t, 1, len(actual.Platforms), "Expected exactly one platform in the response")

	// Compare the relevant fields (PlatformName) for each item in the response.
	for i, expectedPlatform := range expected {
		assert.Equal(t, expectedPlatform.PlatformName, actual.Platforms[i].PlatformName)
	}
}

func TestListArchsUsingTeamUserBeforeCreate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /arch/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/arch/list", func(c *gin.Context) {
		handler.ListArchs(c)
	})

	// Create a POST request for the /arch/list endpoint.
	req, err := http.NewRequest("GET", "/arch/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type ArchInfo struct {
		ID         string `json:"ID"`
		ArchID     string `json:"ArchID"`
		Updated_at string `json:"Updated_at"`
	}
	type ArchResponse struct {
		Archs []ArchInfo `json:"archs"`
	}

	expected := []ArchInfo{
		{
			ArchID: "universalArch",
		},
	}
	var actual ArchResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	// Verify that we received exactly one arch
	assert.Equal(t, 1, len(actual.Archs), "Expected exactly one arch in the response")

	// Compare the relevant fields (ArchID) for each item in the response.
	for i, expectedArch := range expected {
		assert.Equal(t, expectedArch.ArchID, actual.Archs[i].ArchID)
	}
}

var idTeamApp string

func TestAppCreateTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.CreateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"app": "teamapp"}`
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/create endpoint
	req, err := http.NewRequest("POST", "/app/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createAppResult.Created" key in the response
	id, idExists := response["createAppResult.Created"]
	assert.True(t, idExists)
	idTeamApp = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idTeamApp)
}

func TestListAppsUsingTeamUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/app/list", func(c *gin.Context) {
		handler.ListApps(c)
	})

	// Create a POST request for the /app/list endpoint.
	req, err := http.NewRequest("GET", "/app/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type AppInfo struct {
		ID         string `json:"ID"`
		AppName    string `json:"AppName"`
		Owner      string `json:"Owner"`
		Updated_at string `json:"Updated_at"`
	}
	type AppResponse struct {
		Apps []AppInfo `json:"apps"`
	}

	expected := []AppInfo{
		{
			AppName: "testapp",
			Owner:   "admin",
		},
		{
			AppName: "teamapp",
			Owner:   "admin",
		},
	}
	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (ChannelName) for each item in the response.
	for i, expectedApp := range expected {
		logrus.Infoln("expectedApp.AppName", expectedApp.AppName)
		logrus.Infoln("actual.Apps[i].AppName", actual.Apps[i].AppName)
		assert.Equal(t, expectedApp.AppName, actual.Apps[i].AppName)
		assert.Equal(t, expectedApp.Owner, actual.Apps[i].Owner)
	}
}

func TestFailedDeleteTeamUserApp(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/app/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.DeleteApp(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/app/delete?id="+idTeamApp, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	expected := `{"error":"Permission denied"}`
	assert.Equal(t, expected, w.Body.String())
}

var idTeamChannel string

func TestChannelCreateTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceChannels, mongoDatabase), func(c *gin.Context) {
		handler.CreateChannel(c)
	})

	payload := `{
		"channel": "teamchannel"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/channel/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createChannelResult.Created" key in the response
	id, idExists := response["createChannelResult.Created"]
	assert.True(t, idExists)
	idTeamChannel = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idTeamChannel)
}

func TestListChannelsUsingTeamUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/channel/list", func(c *gin.Context) {
		handler.ListChannels(c)
	})

	// Create a POST request for the /channel/list endpoint.
	req, err := http.NewRequest("GET", "/channel/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type ChannelInfo struct {
		ID          string `json:"ID"`
		ChannelName string `json:"ChannelName"`
		Owner       string `json:"Owner"`
		Updated_at  string `json:"Updated_at"`
	}
	type ChannelResponse struct {
		Channels []ChannelInfo `json:"channels"`
	}

	expected := []ChannelInfo{
		{
			ChannelName: "stable",
			Owner:       "admin",
		},
		{
			ChannelName: "teamchannel",
			Owner:       "admin",
		},
	}
	var actual ChannelResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (ChannelName) for each item in the response.
	for i, expectedChannel := range expected {
		assert.Equal(t, expectedChannel.ChannelName, actual.Channels[i].ChannelName)
		assert.Equal(t, expectedChannel.Owner, actual.Channels[i].Owner)
	}
}

func TestFailedDeleteTeamUserChannel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/channel/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceChannels, mongoDatabase), func(c *gin.Context) {
		handler.DeleteChannel(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/channel/delete?id="+idTeamChannel, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	expected := `{"error":"Permission denied"}`
	assert.Equal(t, expected, w.Body.String())
}

var idTeamPlatform string

func TestPlatformCreateTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourcePlatforms, mongoDatabase), func(c *gin.Context) {
		handler.CreatePlatform(c)
	})

	payload := `{
		"platform": "teamplatform"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/platform/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createChannelResult.Created" key in the response
	id, idExists := response["createPlatformResult.Created"]
	assert.True(t, idExists)
	idTeamPlatform = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idTeamPlatform)
}

func TestListPlatformsUsingTeamUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/platform/list", func(c *gin.Context) {
		handler.ListPlatforms(c)
	})

	// Create a POST request for the /channel/list endpoint.
	req, err := http.NewRequest("GET", "/platform/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type PlatformInfo struct {
		ID           string `json:"ID"`
		PlatformName string `json:"PlatformName"`
		Owner        string `json:"Owner"`
		Updated_at   string `json:"Updated_at"`
	}
	type PlatformResponse struct {
		Platforms []PlatformInfo `json:"platforms"`
	}

	expected := []PlatformInfo{
		{
			PlatformName: "universalPlatform",
			Owner:        "admin",
		},
		{
			PlatformName: "teamplatform",
			Owner:        "admin",
		},
	}
	var actual PlatformResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (ChannelName) for each item in the response.
	for i, expectedPlatform := range expected {
		assert.Equal(t, expectedPlatform.PlatformName, actual.Platforms[i].PlatformName)
		assert.Equal(t, expectedPlatform.Owner, actual.Platforms[i].Owner)
	}
}

func TestFailedDeleteTeamUserPlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourcePlatforms, mongoDatabase), func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+idTeamPlatform, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	expected := `{"error":"Permission denied"}`
	assert.Equal(t, expected, w.Body.String())
}

var idTeamArch string

func TestArchCreateTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceArchs, mongoDatabase), func(c *gin.Context) {
		handler.CreateArch(c)
	})

	payload := `{
		"arch": "teamarch"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/create endpoint
	req, err := http.NewRequest("POST", "/arch/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "createChannelResult.Created" key in the response
	id, idExists := response["createArchResult.Created"]
	assert.True(t, idExists)
	idTeamArch = id.(string)
	assert.True(t, idExists)
	assert.NotEmpty(t, idTeamArch)
}

func TestListArchsUsingTeamUser(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/arch/list", func(c *gin.Context) {
		handler.ListArchs(c)
	})

	// Create a POST request for the /channel/list endpoint.
	req, err := http.NewRequest("GET", "/arch/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type ArchInfo struct {
		ID         string `json:"ID"`
		ArchID     string `json:"ArchID"`
		Owner      string `json:"Owner"`
		Updated_at string `json:"Updated_at"`
	}
	type ArchResponse struct {
		Archs []ArchInfo `json:"archs"`
	}

	expected := []ArchInfo{
		{
			ArchID: "universalArch",
			Owner:  "admin",
		},
		{
			ArchID: "teamarch",
			Owner:  "admin",
		},
	}
	var actual ArchResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (ChannelName) for each item in the response.
	for i, expectedArch := range expected {
		assert.Equal(t, expectedArch.ArchID, actual.Archs[i].ArchID)
		assert.Equal(t, expectedArch.Owner, actual.Archs[i].Owner)
	}
}

func TestFailedDeleteTeamUserArch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/arch/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceArchs, mongoDatabase), func(c *gin.Context) {
		handler.DeleteArch(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/arch/delete?id="+idTeamArch, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	expected := `{"error":"Permission denied"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestFailedUpdateTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/user/update", utils.AuthMiddleware(mongoDatabase), utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		handler.UpdateTeamUser(c)
	})

	type Permissions struct {
		Create   bool     `json:"create"`
		Delete   bool     `json:"delete"`
		Edit     bool     `json:"edit"`
		Download bool     `json:"download,omitempty"`
		Upload   bool     `json:"upload,omitempty"`
		Allowed  []string `json:"allowed"`
	}

	type Payload struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		Permissions struct {
			Apps      Permissions `json:"apps"`
			Channels  Permissions `json:"channels"`
			Platforms Permissions `json:"platforms"`
			Archs     Permissions `json:"archs"`
		} `json:"permissions"`
	}

	payload := Payload{
		Username: "teamuser1",
		Password: "password123",
	}
	// It's unclear why, but if we pass a plain string in the array, everything works as expected. However, if we pass a variable containing a string value, it still exists throughout the process, but ends up being added to the database as an empty value.
	// There were many attempts to construct the request body using Sprintf, with new variables, or fetching the ID during the test — nothing helped.
	// The behavior is very strange. It seems that passing two identical values resolves the issue.
	// This has nothing to do with the application code — only one element from the array gets added to the database, so this quirk appears to relate specifically to the testing process.

	payload.Permissions.Apps = Permissions{
		Create: false, Delete: true, Edit: true, Download: true, Upload: false,
		Allowed: []string{idTestappApp, idTestappApp, idTeamApp},
	}
	payload.Permissions.Channels = Permissions{
		Create: false, Delete: true, Edit: true,
		Allowed: []string{idStableChannel, idStableChannel, idTeamChannel},
	}
	payload.Permissions.Platforms = Permissions{
		Create: false, Delete: true, Edit: true,
		Allowed: []string{platformId, platformId, idTeamPlatform},
	}
	payload.Permissions.Archs = Permissions{
		Create: false, Delete: true, Edit: true,
		Allowed: []string{archId, archId, idTeamArch},
	}

	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		log.Fatal(err)
	}
	jsonString := string(jsonBytes)

	fmt.Println("payload", jsonString)
	req, err := http.NewRequest("POST", "/user/update", bytes.NewBufferString(jsonString))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"Admin access required"}`
	assert.Equal(t, expected, w.Body.String())
}

var teamUserID string

func TestListTeamUsers(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/users/list", utils.AuthMiddleware(mongoDatabase), utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		handler.ListTeamUsers(c)
	})

	req, err := http.NewRequest("GET", "/users/list", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+authToken)

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the response to get the team user ID
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Extract the team user ID from the response
	users := response["users"].([]interface{})
	teamUser := users[0].(map[string]interface{})
	teamUserID = teamUser["id"].(string)
	// Check that the teamUserID variable has been set
	assert.NotEmpty(t, teamUserID)
}

var adminID string

func TestWhoAmIAdmin(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/whoami", utils.AuthMiddleware(mongoDatabase), func(c *gin.Context) {
		handler.Whoami(c)
	})

	req, err := http.NewRequest("GET", "/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+authToken)

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Extract the team user ID from the response
	adminID = response["id"].(string)
	adminName := response["username"].(string)
	isAdmin := response["is_admin"].(bool)
	// Check that the teamUserID variable has been set
	assert.NotEmpty(t, adminID)
	assert.NotEmpty(t, adminName)
	assert.True(t, isAdmin)
}

func TestWhoAmITeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/whoami", utils.AuthMiddleware(mongoDatabase), func(c *gin.Context) {
		handler.Whoami(c)
	})

	req, err := http.NewRequest("GET", "/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+teamUserToken)

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Extract the team user ID from the response
	teamUserName := response["username"].(string)
	isAdmin := response["is_admin"].(bool)
	permissions := response["permissions"].(map[string]interface{})
	// Check that the teamUserID variable has been set
	assert.NotEmpty(t, teamUserName)
	assert.False(t, isAdmin)
	assert.NotNil(t, permissions)
	assert.Equal(t, 4, len(permissions))
}
func TestFailedRegenerateReportKeyWithTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/report-keys/regenerate", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.RegenerateReportKey(c)
	})

	payload := `{"app_id": "` + idTestappApp + `"}`
	req, err := http.NewRequest("POST", "/report-keys/regenerate", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "Permission denied", response["error"].(string))
}

// ---------------------------------------------------------------------------
// Report ingestion / aggregation / storage integration helpers and tests.
// These run against the real Mongo, Redis and object storage configured for
// the suite. Every test isolates itself by using a unique event.reason (and
// therefore a unique groupHash), so assertions never depend on global counts.
// ---------------------------------------------------------------------------

const (
	rpVersion  = "1.0.0"
	rpChannel  = "stable"
	rpPlatform = "linux"
	rpArch     = "amd64"
	rpType     = "crash"
)

func reportAppName(t *testing.T, appIDHex string) string {
	oid, err := primitive.ObjectIDFromHex(appIDHex)
	require.NoError(t, err)
	var doc struct {
		AppName string `bson:"app_name"`
	}
	err = mongoDatabase.Collection("apps_meta").FindOne(context.TODO(), bson.M{"_id": oid}).Decode(&doc)
	require.NoError(t, err)
	return doc.AppName
}

func reportKeyForApp(t *testing.T, appIDHex string) string {
	oid, err := primitive.ObjectIDFromHex(appIDHex)
	require.NoError(t, err)
	var doc struct {
		KeyValue string `bson:"key_value"`
	}
	err = mongoDatabase.Collection("report_keys").FindOne(context.TODO(), bson.M{"app_id": oid}).Decode(&doc)
	require.NoError(t, err)
	return doc.KeyValue
}

func computeReportGroupHash(name, version, channel, platform, arch, etype, reason string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{name, version, channel, platform, arch, etype, reason}, "|")))
	return hex.EncodeToString(sum[:])
}

func reportBody(name, version, channel, platform, arch, etype, reason string) string {
	return fmt.Sprintf(
		`{"application":{"name":"%s","version":"%s","channel":"%s"},"system":{"platform":"%s","arch":"%s"},"event":{"type":"%s","reason":"%s"}}`,
		name, version, channel, platform, arch, etype, reason,
	)
}

func reportBodyWithDetails(name, reason, encoding, contentType, payload string) string {
	return fmt.Sprintf(
		`{"application":{"name":"%s","version":"%s","channel":"%s"},"system":{"platform":"%s","arch":"%s"},"event":{"type":"%s","reason":"%s"},"details":{"encoding":"%s","content_type":"%s","payload":"%s"}}`,
		name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason, encoding, contentType, payload,
	)
}

func gzipBase64(t *testing.T, data []byte) string {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func serveReportIngest(authHeader, deviceID, body string) *httptest.ResponseRecorder {
	router := gin.Default()
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/reports/ingest", func(c *gin.Context) { h.IngestReport(c) })

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("POST", "/reports/ingest", bytes.NewBufferString(body))
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if deviceID != "" {
		req.Header.Set("X-Device-ID", deviceID)
	}
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	return w
}

func ingestWithKey(key, deviceID, body string) *httptest.ResponseRecorder {
	return serveReportIngest("Bearer "+key, deviceID, body)
}

func getReportGroupDoc(t *testing.T, appIDHex, hash string) *model.ReportGroup {
	oid, err := primitive.ObjectIDFromHex(appIDHex)
	require.NoError(t, err)
	var g model.ReportGroup
	err = mongoDatabase.Collection("report_groups").FindOne(context.TODO(), bson.M{"app_id": oid, "groupHash": hash}).Decode(&g)
	if err == mongo.ErrNoDocuments {
		return nil
	}
	require.NoError(t, err)
	return &g
}

func countReportBlobDocs(t *testing.T, appIDHex, hash string) int64 {
	oid, err := primitive.ObjectIDFromHex(appIDHex)
	require.NoError(t, err)
	n, err := mongoDatabase.Collection("report_blobs").CountDocuments(context.TODO(), bson.M{"app_id": oid, "groupHash": hash})
	require.NoError(t, err)
	return n
}

// flushReportRateLimits clears only the report rate-limit counters so a test's
// fixed-window buckets start clean, without disturbing other Redis state.
func flushReportRateLimits(t *testing.T) {
	if redisClient == nil {
		return
	}
	keys, err := redisClient.Keys(context.TODO(), "reports:rl:*").Result()
	require.NoError(t, err)
	if len(keys) > 0 {
		require.NoError(t, redisClient.Del(context.TODO(), keys...).Err())
	}
}

// cleanupReportApp removes a test-created app and all of its report artifacts so
// later legacy tests (e.g. the "no report keys remain" assertion) are unaffected.
// Groups go through the delete API because that is what erases their stored blobs;
// the direct deletes below only cover what the API cannot reach.
func cleanupReportApp(token, appIDHex string) {
	oid, err := primitive.ObjectIDFromHex(appIDHex)
	if err != nil {
		return
	}
	ctx := context.TODO()

	hashes, err := mongoDatabase.Collection("report_groups").Distinct(ctx, "groupHash", bson.M{"app_id": oid})
	if err != nil {
		logrus.Errorf("Failed to list report groups of %s: %v", appIDHex, err)
	}
	for _, h := range hashes {
		hash, ok := h.(string)
		if !ok {
			continue
		}
		if w := serveDeleteReportGroup(token, hash); w.Code != http.StatusOK {
			logrus.Errorf("Failed to delete report group %s: %s", hash, w.Body.String())
		}
	}

	mongoDatabase.Collection("report_keys").DeleteMany(ctx, bson.M{"app_id": oid})
	mongoDatabase.Collection("report_groups").DeleteMany(ctx, bson.M{"app_id": oid})
	mongoDatabase.Collection("report_blobs").DeleteMany(ctx, bson.M{"app_id": oid})
	mongoDatabase.Collection("apps_meta").DeleteOne(ctx, bson.M{"_id": oid})
}

func createReportEnabledApp(t *testing.T, token, name string) string {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		h.CreateApp(c)
	})

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	dataPart, err := writer.CreateFormField("data")
	require.NoError(t, err)
	_, err = dataPart.Write([]byte(fmt.Sprintf(`{"app": "%s", "reports": "true"}`, name)))
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	req, _ := http.NewRequest("POST", "/app/create", body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var resp map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	id, ok := resp["createAppResult.Created"]
	require.True(t, ok, w.Body.String())
	appID := id.(string)
	t.Cleanup(func() { cleanupReportApp(token, appID) })
	return appID
}

func TestReportIngestAuth(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "auth_probe")

	t.Run("missing header", func(t *testing.T) {
		w := serveReportIngest("", "dev-auth-1", body)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
	t.Run("non-bearer scheme", func(t *testing.T) {
		w := serveReportIngest("Basic "+key, "dev-auth-2", body)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
	t.Run("unknown key", func(t *testing.T) {
		w := ingestWithKey(utils.ReportKeyPrefix+strings.Repeat("0", 64), "dev-auth-3", body)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})
}

func TestReportIngestMissingDeviceID(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "no_device")
	w := ingestWithKey(key, "", body)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestReportIngestAppNameMismatch(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	// Valid app name that is not the key's application -> 403.
	body := reportBody("someotherapp", rpVersion, rpChannel, rpPlatform, rpArch, rpType, "mismatch")
	w := ingestWithKey(key, "dev-mismatch", body)
	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestReportIngestMalformedJSON(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	w := ingestWithKey(key, "dev-malformed", `{"application":`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestReportIngestMissingRequiredFields(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)

	full := map[string]string{
		"application.name":    name,
		"application.version": rpVersion,
		"application.channel": rpChannel,
		"system.platform":     rpPlatform,
		"system.arch":         rpArch,
		"event.type":          rpType,
		"event.reason":        "missing_fields",
	}

	for _, drop := range []string{
		"application.name", "application.version", "application.channel",
		"system.platform", "system.arch", "event.type", "event.reason",
	} {
		t.Run("missing "+drop, func(t *testing.T) {
			f := make(map[string]string, len(full))
			for k, v := range full {
				if k == drop {
					continue
				}
				f[k] = v
			}
			body := fmt.Sprintf(
				`{"application":{"name":"%s","version":"%s","channel":"%s"},"system":{"platform":"%s","arch":"%s"},"event":{"type":"%s","reason":"%s"}}`,
				f["application.name"], f["application.version"], f["application.channel"],
				f["system.platform"], f["system.arch"], f["event.type"], f["event.reason"],
			)
			w := ingestWithKey(key, "dev-missing-"+drop, body)
			assert.Equal(t, http.StatusBadRequest, w.Code, "dropping %s must be rejected", drop)
		})
	}
}

func TestReportIngestInvalidEventType(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, "explosion", "bad_type")
	w := ingestWithKey(key, "dev-badtype", body)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestReportIngestInvalidEventReason(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	for _, reason := range []string{"has space", "pipe|char", strings.Repeat("a", 129)} {
		body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
		w := ingestWithKey(key, "dev-badreason", body)
		assert.Equalf(t, http.StatusBadRequest, w.Code, "reason %q must be rejected", reason)
	}
}

func TestReportIngestBodyTooLarge(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)

	prev := viper.Get("REPORTS_MAX_BODY_BYTES")
	viper.Set("REPORTS_MAX_BODY_BYTES", 16)
	defer viper.Set("REPORTS_MAX_BODY_BYTES", prev)

	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "too_large")
	w := ingestWithKey(key, "dev-toolarge", body)
	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
}

func TestReportIngestAggregation(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "aggregation_count"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	const n = 3
	var firstSeen primitive.DateTime
	for i := 0; i < n; i++ {
		// Distinct device id each time to dodge the per-device+group hourly limit.
		w := ingestWithKey(key, fmt.Sprintf("dev-agg-%d", i), body)
		require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
		if i == 0 {
			firstSeen = getReportGroupDoc(t, idTestappApp, hash).Stats.FirstSeen
		}
		time.Sleep(5 * time.Millisecond)
	}

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, int64(n), g.Stats.Count)
	assert.Equal(t, firstSeen, g.Stats.FirstSeen, "firstSeen must stay fixed")
	// Millisecond precision: lastSeen never moves backwards as the group accumulates.
	assert.GreaterOrEqual(t, int64(g.Stats.LastSeen), int64(firstSeen), "lastSeen must advance")
}

func TestReportIngestDistinctReasonDistinctGroup(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)

	h1 := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "distinct_a")
	h2 := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "distinct_b")
	require.NotEqual(t, h1, h2)

	w1 := ingestWithKey(key, "dev-distinct-1", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "distinct_a"))
	w2 := ingestWithKey(key, "dev-distinct-2", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "distinct_b"))
	require.Equal(t, http.StatusAccepted, w1.Code)
	require.Equal(t, http.StatusAccepted, w2.Code)

	assert.NotNil(t, getReportGroupDoc(t, idTestappApp, h1))
	assert.NotNil(t, getReportGroupDoc(t, idTestappApp, h2))
}

func TestReportIngestTenantIsolation(t *testing.T) {
	flushReportRateLimits(t)
	appID1 := createReportEnabledApp(t, authToken, "test")
	appID2 := createReportEnabledApp(t, authTokenSecondUser, "test")
	require.NotEqual(t, appID1, appID2)

	key1 := reportKeyForApp(t, appID1)
	key2 := reportKeyForApp(t, appID2)

	reason := "tenant_isolation"
	// Identical dimensions (same app name "test") -> identical groupHash...
	hash := computeReportGroupHash("test", rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	body := reportBody("test", rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	require.Equal(t, http.StatusAccepted, ingestWithKey(key1, "dev-tenant-1", body).Code)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key2, "dev-tenant-2", body).Code)

	// ...but two separate report_groups docs, scoped by app_id, counts never merge.
	g1 := getReportGroupDoc(t, appID1, hash)
	g2 := getReportGroupDoc(t, appID2, hash)
	require.NotNil(t, g1)
	require.NotNil(t, g2)
	assert.NotEqual(t, g1.AppID, g2.AppID)
	assert.Equal(t, int64(1), g1.Stats.Count)
	assert.Equal(t, int64(1), g2.Stats.Count)
	assert.NotEqual(t, g1.Owner, g2.Owner)
}

func TestReportRateLimitPerDevice(t *testing.T) {
	if redisClient == nil {
		t.Skip("rate limiting requires Redis (ENABLE_TELEMETRY)")
	}
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "rl_per_device"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	w1 := ingestWithKey(key, "dev-rl-same", body)
	require.Equal(t, http.StatusAccepted, w1.Code)
	w2 := ingestWithKey(key, "dev-rl-same", body)
	assert.Equal(t, http.StatusTooManyRequests, w2.Code)

	// The base count from the first (accepted) request is still present.
	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, int64(1), g.Stats.Count)
}

func TestReportRateLimitDifferentReasonSameDevice(t *testing.T) {
	if redisClient == nil {
		t.Skip("rate limiting requires Redis (ENABLE_TELEMETRY)")
	}
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)

	w1 := ingestWithKey(key, "dev-rl-multi", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "rl_reason_a"))
	w2 := ingestWithKey(key, "dev-rl-multi", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "rl_reason_b"))
	assert.Equal(t, http.StatusAccepted, w1.Code)
	assert.Equal(t, http.StatusAccepted, w2.Code, "different group must not share the per-device limit")
}

func TestReportRateLimitPerGroup(t *testing.T) {
	if redisClient == nil {
		t.Skip("rate limiting requires Redis (ENABLE_TELEMETRY)")
	}
	flushReportRateLimits(t)
	prev := viper.Get("REPORTS_RATE_LIMIT_PER_KEY_PER_MINUTE")
	viper.Set("REPORTS_RATE_LIMIT_PER_KEY_PER_MINUTE", 1000)
	defer viper.Set("REPORTS_RATE_LIMIT_PER_KEY_PER_MINUTE", prev)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "rl_per_group"
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	// 30/min per group; distinct devices so only the per-group window trips.
	accepted, limited := 0, 0
	for i := 0; i < 31; i++ {
		w := ingestWithKey(key, fmt.Sprintf("dev-rlgrp-%d", i), body)
		switch w.Code {
		case http.StatusAccepted:
			accepted++
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Fatalf("unexpected status %d: %s", w.Code, w.Body.String())
		}
	}
	assert.Equal(t, 30, accepted)
	assert.Equal(t, 1, limited)
}

func TestReportRateLimitPerKey(t *testing.T) {
	if redisClient == nil {
		t.Skip("rate limiting requires Redis (ENABLE_TELEMETRY)")
	}
	flushReportRateLimits(t)
	prev := viper.Get("REPORTS_RATE_LIMIT_PER_KEY_PER_MINUTE")
	viper.Set("REPORTS_RATE_LIMIT_PER_KEY_PER_MINUTE", 2)
	defer viper.Set("REPORTS_RATE_LIMIT_PER_KEY_PER_MINUTE", prev)

	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)

	// Distinct devices and groups so only the per-key window can trip.
	codes := []int{}
	for i := 0; i < 3; i++ {
		body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, fmt.Sprintf("rl_key_%d", i))
		w := ingestWithKey(key, fmt.Sprintf("dev-rlkey-%d", i), body)
		codes = append(codes, w.Code)
	}
	assert.Equal(t, http.StatusAccepted, codes[0])
	assert.Equal(t, http.StatusAccepted, codes[1])
	assert.Equal(t, http.StatusTooManyRequests, codes[2])
}

func TestReportDetailsStored(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "details_stored"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	raw := []byte(`{"message":"expected sha256 != actual sha256","stack":"a\nb\nc"}`)
	payload := gzipBase64(t, raw)
	body := reportBodyWithDetails(name, reason, "gzip+base64", "application/json", payload)

	w := ingestWithKey(key, "dev-details-stored", body)
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())

	var resp model.ReportIngestResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.True(t, resp.StoredDetails)
	assert.Equal(t, hash, resp.GroupHash)

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, int64(1), g.Stats.DetailsStored)

	oid, _ := primitive.ObjectIDFromHex(idTestappApp)
	var blob model.ReportBlob
	require.NoError(t, mongoDatabase.Collection("report_blobs").FindOne(context.TODO(), bson.M{"app_id": oid, "groupHash": hash}).Decode(&blob))

	bucket := viper.GetString("S3_BUCKET_NAME_PRIVATE")
	assert.Equal(t, bucket, blob.Storage.Bucket, "details must land in the private bucket")
	assert.Equal(t, "gzip", blob.Storage.Encoding)
	assert.Equal(t, int64(len(raw)), blob.Storage.DecompressedSize)

	// expiresAt ~= createdAt + REPORTS_BLOB_RETENTION_DAYS.
	retention := viper.GetInt("REPORTS_BLOB_RETENTION_DAYS")
	if retention <= 0 {
		retention = 30
	}
	delta := blob.ExpiresAt.Time().Sub(blob.CreatedAt.Time())
	assert.InDelta(t, float64(retention), delta.Hours()/24, 1.0)

	// The stored object holds the compressed bytes: download and decompress.
	storageClient, err := utils.NewStorageFactory(viper.GetViper()).CreateStorageClient()
	require.NoError(t, err)
	tmp := filepath.Join(t.TempDir(), "blob.json.gz")
	require.NoError(t, storageClient.DownloadObject(context.TODO(), bucket, blob.Storage.Key, tmp))
	f, err := os.Open(tmp)
	require.NoError(t, err)
	defer f.Close()
	zr, err := gzip.NewReader(f)
	require.NoError(t, err)
	got, err := io.ReadAll(zr)
	require.NoError(t, err)
	assert.Equal(t, raw, got)
}

func TestReportDetailsUnsupportedEncoding(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "details_bad_encoding"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	payload := gzipBase64(t, []byte(`{}`))
	body := reportBodyWithDetails(name, reason, "zstd", "application/json", payload)
	w := ingestWithKey(key, "dev-details-enc", body)
	assert.Equal(t, http.StatusBadRequest, w.Code)

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g, "base count must be incremented even when details are rejected")
	assert.Equal(t, int64(1), g.Stats.Count)
	assert.Equal(t, int64(1), g.Stats.DetailsRejected)
	assert.Equal(t, int64(0), g.Stats.DetailsStored)
}

func TestReportDetailsCompressedTooLarge(t *testing.T) {
	flushReportRateLimits(t)
	prev := viper.Get("REPORTS_MAX_DETAILS_COMPRESSED_BYTES")
	viper.Set("REPORTS_MAX_DETAILS_COMPRESSED_BYTES", 16)
	defer viper.Set("REPORTS_MAX_DETAILS_COMPRESSED_BYTES", prev)

	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "details_compressed_big"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	payload := gzipBase64(t, bytes.Repeat([]byte("abcdefgh"), 256))
	body := reportBodyWithDetails(name, reason, "gzip+base64", "application/json", payload)
	w := ingestWithKey(key, "dev-details-comp", body)
	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, int64(1), g.Stats.Count)
	assert.Equal(t, int64(1), g.Stats.DetailsRejected)
}

func TestReportDetailsZipBomb(t *testing.T) {
	flushReportRateLimits(t)
	prev := viper.Get("REPORTS_MAX_DETAILS_DECOMPRESSED_BYTES")
	viper.Set("REPORTS_MAX_DETAILS_DECOMPRESSED_BYTES", 1000)
	defer viper.Set("REPORTS_MAX_DETAILS_DECOMPRESSED_BYTES", prev)

	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "details_zip_bomb"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	// Small compressed, large decompressed.
	payload := gzipBase64(t, bytes.Repeat([]byte("a"), 200000))
	body := reportBodyWithDetails(name, reason, "gzip+base64", "application/json", payload)
	w := ingestWithKey(key, "dev-details-bomb", body)
	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, int64(1), g.Stats.Count, "base count preserved")
	assert.Equal(t, int64(1), g.Stats.DetailsRejected)
}

func TestReportBlobRetention(t *testing.T) {
	flushReportRateLimits(t)
	prev := viper.Get("REPORTS_MAX_BLOBS_PER_GROUP")
	viper.Set("REPORTS_MAX_BLOBS_PER_GROUP", 2)
	defer viper.Set("REPORTS_MAX_BLOBS_PER_GROUP", prev)

	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "blob_retention"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	for i := 0; i < 4; i++ {
		payload := gzipBase64(t, []byte(fmt.Sprintf(`{"n":%d}`, i)))
		body := reportBodyWithDetails(name, reason, "gzip+base64", "application/json", payload)
		w := ingestWithKey(key, fmt.Sprintf("dev-retention-%d", i), body)
		require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
		time.Sleep(5 * time.Millisecond)
	}

	assert.Equal(t, int64(2), countReportBlobDocs(t, idTestappApp, hash), "only the 2 newest blobs are retained")
}

func setAppReports(t *testing.T, token, appIDHex, appName string, enabled bool) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		h.UpdateApp(c)
	})

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	dataPart, err := writer.CreateFormField("data")
	require.NoError(t, err)
	_, err = dataPart.Write([]byte(fmt.Sprintf(`{"id": "%s", "app": "%s", "reports": "%t"}`, appIDHex, appName, enabled)))
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	req, _ := http.NewRequest("POST", "/app/update", body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestReportIngestDisablingReportsRevokesKey(t *testing.T) {
	flushReportRateLimits(t)
	appID := createReportEnabledApp(t, authToken, "lifecycleapp")
	key := reportKeyForApp(t, appID)
	body := reportBody("lifecycleapp", rpVersion, rpChannel, rpPlatform, rpArch, rpType, "lifecycle")

	// Key works while reports are enabled.
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-lifecycle", body).Code)

	// Disabling reports deletes the report key (handler syncs the lifecycle).
	setAppReports(t, authToken, appID, "lifecycleapp", false)

	// The old key no longer resolves -> 401.
	w := ingestWithKey(key, "dev-lifecycle", body)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestUpdateTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/user/update", utils.AuthMiddleware(mongoDatabase), utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		handler.UpdateTeamUser(c)
	})

	type Permissions struct {
		Create   bool     `json:"create"`
		Delete   bool     `json:"delete"`
		Edit     bool     `json:"edit"`
		Download bool     `json:"download,omitempty"`
		Upload   bool     `json:"upload,omitempty"`
		Allowed  []string `json:"allowed"`
	}

	type Payload struct {
		ID          string `json:"id"`
		Username    string `json:"username"`
		Password    string `json:"password"`
		Permissions struct {
			Apps      Permissions `json:"apps"`
			Channels  Permissions `json:"channels"`
			Platforms Permissions `json:"platforms"`
			Archs     Permissions `json:"archs"`
		} `json:"permissions"`
	}

	payload := Payload{
		ID:       teamUserID,
		Username: "teamuser1",
		Password: "password123",
	}
	// It's unclear why, but if we pass a plain string in the array, everything works as expected. However, if we pass a variable containing a string value, it still exists throughout the process, but ends up being added to the database as an empty value.
	// There were many attempts to construct the request body using Sprintf, with new variables, or fetching the ID during the test — nothing helped.
	// The behavior is very strange. It seems that passing two identical values resolves the issue.
	// This has nothing to do with the application code — only one element from the array gets added to the database, so this quirk appears to relate specifically to the testing process.

	payload.Permissions.Apps = Permissions{
		Create: false, Delete: true, Edit: true, Download: true, Upload: false,
		Allowed: []string{idTestappApp, idTestappApp, idTeamApp},
	}
	payload.Permissions.Channels = Permissions{
		Create: false, Delete: true, Edit: true,
		Allowed: []string{idStableChannel, idStableChannel, idTeamChannel},
	}
	payload.Permissions.Platforms = Permissions{
		Create: false, Delete: true, Edit: true,
		Allowed: []string{platformId, platformId, idTeamPlatform},
	}
	payload.Permissions.Archs = Permissions{
		Create: false, Delete: true, Edit: true,
		Allowed: []string{archId, archId, idTeamArch},
	}

	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		log.Fatal(err)
	}
	jsonString := string(jsonBytes)

	fmt.Println("payload", jsonString)
	req, err := http.NewRequest("POST", "/user/update", bytes.NewBufferString(jsonString))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"message":"Team user updated successfully"}`
	assert.Equal(t, expected, w.Body.String())

	// Setting a password revokes the team user's sessions, so later tests need a fresh token.
	teamUserToken = loginToken(t, "teamuser1", "password123")
}

func loginToken(t *testing.T, username, password string) string {
	t.Helper()
	router := gin.New()
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/login", h.Login)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/login", bytes.NewBufferString(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var response struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	require.NotEmpty(t, response.Token)
	return response.Token
}

// At this point the team user has apps.download and allowed_apps = [testapp, teamApp],
// so the read API becomes exercisable for both admin and a scoped team user.

func uploadVersionAsAdmin(t *testing.T, appName, version string) string {
	t.Helper()
	return uploadVersionToChannelAsAdmin(t, appName, version, "stable")
}

func uploadVersionToChannelAsAdmin(t *testing.T, appName, version, channel string) string {
	t.Helper()
	return uploadVersionToChannelAsAdminPublished(t, appName, version, channel, false)
}

func uploadVersionToChannelAsAdminPublished(t *testing.T, appName, version, channel string, publish bool) string {
	t.Helper()

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	file, err := os.Open("LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base("LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(part, file)
	if err != nil {
		t.Fatal(err)
	}
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"app_name": "%s", "version": "%s", "channel": "%s", "publish": %t, "critical": false, "platform": "universalPlatform", "arch": "universalArch"}`, appName, version, channel, publish)
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequest("POST", "/upload", body)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+authToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	id, idExists := response["uploadResult.Uploaded"]
	assert.True(t, idExists)

	return id.(string)
}

func serveDeleteVersion(t *testing.T, token string, appIDs ...string) *httptest.ResponseRecorder {
	t.Helper()

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	req, err := http.NewRequest("DELETE", bulkDeleteQuery(appIDs), nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+token)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// The team user now has apps.delete and "teamapp" in the allowed apps list, so a
// version of it is theirs to remove even though the version is owned by the admin.
func TestDeleteVersionUsingTeamUser(t *testing.T) {
	appID := uploadVersionAsAdmin(t, "teamapp", "1.0.0.0")

	w := serveDeleteVersion(t, teamUserToken, appID)

	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteSpecificAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestFailedDeleteVersionUsingTeamUserOfNotAllowedApp(t *testing.T) {
	// "public testapp" is not in the allowed apps list of the team user.
	appID := uploadVersionAsAdmin(t, "public testapp", "1.0.0.0")

	w := serveDeleteVersion(t, teamUserToken, appID)

	assert.Equal(t, http.StatusForbidden, w.Code)

	expected := `{"error":"you don't have access to this app"}`
	assert.Equal(t, expected, w.Body.String())

	// Nothing was deleted, so the admin still removes it.
	w = serveDeleteVersion(t, authToken, appID)

	assert.Equal(t, http.StatusOK, w.Code)

	expected = `{"deleteSpecificAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

// Private download access. At this point testapp is private with the default strict mode,
// and the team user may download testapp in the stable channel but not in nightly.

func privateDownloadRouter() *gin.Engine {
	router := gin.Default()
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/download", func(c *gin.Context) { h.DownloadArtifact(c) })
	authorized := router.Group("/", utils.AuthMiddleware(mongoDatabase))
	authorized.POST("/app/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceApps, mongoDatabase), func(c *gin.Context) { h.CreateApp(c) })
	authorized.POST("/app/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) { h.UpdateApp(c) })
	authorized.GET("/download-tokens/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) { h.ListDownloadTokens(c) })
	authorized.POST("/download-tokens/regenerate", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) { h.RegenerateDownloadToken(c) })
	return router
}

func serveDownload(t *testing.T, key string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest("GET", "/download?key="+url.QueryEscape(key), nil)
	require.NoError(t, err)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	privateDownloadRouter().ServeHTTP(w, req)
	return w
}

func serveAppForm(t *testing.T, token, path, payload string) *httptest.ResponseRecorder {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	dataPart, err := writer.CreateFormField("data")
	require.NoError(t, err)
	_, err = dataPart.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	req, err := http.NewRequest("POST", path, body)
	require.NoError(t, err)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	privateDownloadRouter().ServeHTTP(w, req)
	return w
}

func serveRegenerateDownloadToken(t *testing.T, token, appID, channelID string) *httptest.ResponseRecorder {
	t.Helper()
	payload := fmt.Sprintf(`{"app_id": "%s", "channel_id": "%s"}`, appID, channelID)
	req, err := http.NewRequest("POST", "/download-tokens/regenerate", bytes.NewBufferString(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	privateDownloadRouter().ServeHTTP(w, req)
	return w
}

func regenerateDownloadToken(t *testing.T, appID, channelID string) string {
	t.Helper()
	w := serveRegenerateDownloadToken(t, authToken, appID, channelID)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var response map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	return response["token"]
}

func appDownloadMode(t *testing.T, appID string) (string, bool) {
	t.Helper()
	oid, err := primitive.ObjectIDFromHex(appID)
	require.NoError(t, err)
	var app bson.M
	require.NoError(t, mongoDatabase.Collection("apps_meta").FindOne(context.Background(), bson.M{"_id": oid}).Decode(&app))
	mode, ok := app["download_mode"].(string)
	return mode, ok
}

func setTestappDownloadMode(t *testing.T, mode string) {
	t.Helper()
	oid, err := primitive.ObjectIDFromHex(idTestappApp)
	require.NoError(t, err)
	var app model.App
	require.NoError(t, mongoDatabase.Collection("apps_meta").FindOne(context.Background(), bson.M{"_id": oid}).Decode(&app))
	// /app/update resets tuf when it is omitted, so the current value is sent back.
	payload := fmt.Sprintf(`{"id": "%s", "app": "%s", "tuf": "%t", "download_mode": "%s"}`, idTestappApp, app.AppName, app.Tuf, mode)
	w := serveAppForm(t, authToken, "/app/update", payload)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// uploadPrivateVersion uploads a testapp version and returns the private-bucket key of its artifact.
func uploadPrivateVersion(t *testing.T, version, channel string) string {
	t.Helper()
	versionID := uploadVersionToChannelAsAdmin(t, "testapp", version, channel)
	t.Cleanup(func() {
		if w := serveDeleteVersion(t, authToken, versionID); w.Code != http.StatusOK {
			t.Errorf("cleanup of version %s: %s", versionID, w.Body.String())
		}
	})
	oid, err := primitive.ObjectIDFromHex(versionID)
	require.NoError(t, err)
	var doc model.SpecificApp
	require.NoError(t, mongoDatabase.Collection("apps").FindOne(context.Background(), bson.M{"_id": oid}).Decode(&doc))
	require.Len(t, doc.Artifacts, 1)
	require.NotEmpty(t, doc.Artifacts[0].S3Key, "upload must record the private-bucket key")
	require.Equal(t, doc.Artifacts[0].S3Key, utils.PrivateObjectKey(doc.Artifacts[0].Link))
	return doc.Artifacts[0].S3Key
}

// scenarioDownloadToken returns the token a scenario needs: testapp is private and strict, and it is renamed
// to newApp partway through the suite. Public apps are checked without a token.
func scenarioDownloadToken(t *testing.T, appName, channel string) string {
	t.Helper()
	if appName != "testapp" && appName != "newApp" {
		return ""
	}
	if channel == "" {
		return ""
	}
	return testappDownloadToken(t, channel)
}

// testappDownloadToken returns a download token for testapp in the given channel. testapp is private with the
// default strict mode, so version checks without the header are answered as if the app did not exist.
func testappDownloadToken(t *testing.T, channel string) string {
	t.Helper()
	channelIDs := map[string]string{"nightly": idNightlyChannel, "stable": idStableChannel}
	channelID, ok := channelIDs[channel]
	require.True(t, ok, "no channel id for %q", channel)
	// Regenerated per request: other tests drop the app's tokens, and a cached value would then be dead.
	return regenerateDownloadToken(t, idTestappApp, channelID)
}

func cleanupDownloadTokens(t *testing.T) {
	t.Cleanup(func() {
		oid, err := primitive.ObjectIDFromHex(idTestappApp)
		if err != nil {
			return
		}
		mongoDatabase.Collection("download_tokens").DeleteMany(context.Background(), bson.M{"app_id": oid})
	})
}

func TestPrivateAppDefaultDownloadMode(t *testing.T) {
	mode, ok := appDownloadMode(t, idTestappApp)
	require.True(t, ok)
	assert.Equal(t, utils.DefaultDownloadMode(viper.GetViper()), mode)

	_, ok = appDownloadMode(t, idPublicTestappApp)
	assert.False(t, ok, "public apps must not get a download mode")
}

func TestCreatePrivateAppDownloadMode(t *testing.T) {
	w := serveAppForm(t, authToken, "/app/create", `{"app": "privatedownloadinvalid", "private": "true", "download_mode": "public"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"download_mode must be \"unlisted\" or \"strict\""}`, w.Body.String())
	count, err := mongoDatabase.Collection("apps_meta").CountDocuments(context.Background(), bson.M{"app_name": "privatedownloadinvalid"})
	require.NoError(t, err)
	assert.Zero(t, count)

	w = serveAppForm(t, authToken, "/app/create", `{"app": "privatedownloadunlisted", "private": "true", "download_mode": "unlisted"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var response map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	appID := response["createAppResult.Created"]
	t.Cleanup(func() {
		oid, _ := primitive.ObjectIDFromHex(appID)
		mongoDatabase.Collection("apps_meta").DeleteOne(context.Background(), bson.M{"_id": oid})
	})

	mode, ok := appDownloadMode(t, appID)
	require.True(t, ok)
	assert.Equal(t, utils.DownloadModeUnlisted, mode)
}

func TestPrivateAppRejectsCdnEdge(t *testing.T) {
	w := serveAppForm(t, authToken, "/app/create", `{"app": "privatecdn", "private": "true", "cdn": "true"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"cdn cannot be enabled for private apps"}`, w.Body.String())
	count, err := mongoDatabase.Collection("apps_meta").CountDocuments(context.Background(), bson.M{"app_name": "privatecdn"})
	require.NoError(t, err)
	assert.Zero(t, count)

	w = serveAppForm(t, authToken, "/app/update", fmt.Sprintf(`{"id": "%s", "app": "testapp", "cdn": "true"}`, idTestappApp))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"cdn cannot be enabled for private apps"}`, w.Body.String())

	oid, err := primitive.ObjectIDFromHex(idTestappApp)
	require.NoError(t, err)
	var app model.App
	require.NoError(t, mongoDatabase.Collection("apps_meta").FindOne(context.Background(), bson.M{"_id": oid}).Decode(&app))
	assert.False(t, app.CdnEdge)
}

func TestUpdateAppDownloadModeValidation(t *testing.T) {
	w := serveAppForm(t, authToken, "/app/update", fmt.Sprintf(`{"id": "%s", "app": "public testapp", "download_mode": "strict"}`, idPublicTestappApp))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"download_mode is only supported for private apps"}`, w.Body.String())

	w = serveAppForm(t, authToken, "/app/update", fmt.Sprintf(`{"id": "%s", "app": "testapp", "download_mode": "open"}`, idTestappApp))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, `{"error":"download_mode must be \"unlisted\" or \"strict\""}`, w.Body.String())

	mode, _ := appDownloadMode(t, idTestappApp)
	assert.Equal(t, utils.DownloadModeStrict, mode)
}

func TestRegenerateDownloadToken(t *testing.T) {
	cleanupDownloadTokens(t)

	first := regenerateDownloadToken(t, idTestappApp, idStableChannel)
	assert.True(t, strings.HasPrefix(first, utils.DownloadTokenPrefix))
	assert.Len(t, first, len(utils.DownloadTokenPrefix)+64)

	second := regenerateDownloadToken(t, idTestappApp, idStableChannel)
	assert.NotEqual(t, first, second)

	count, err := mongoDatabase.Collection("download_tokens").CountDocuments(context.Background(), bson.M{"token_hash": utils.HashAPIToken(second)})
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)
	count, err = mongoDatabase.Collection("download_tokens").CountDocuments(context.Background(), bson.M{"token_hash": utils.HashAPIToken(first)})
	require.NoError(t, err)
	assert.Zero(t, count, "regeneration must invalidate the previous token")

	cases := map[string]struct {
		token     string
		appID     string
		channelID string
		wantCode  int
		wantBody  string
	}{
		"public app":         {authToken, idPublicTestappApp, idStableChannel, http.StatusBadRequest, `{"error":"download tokens are only available for private apps"}`},
		"unknown channel":    {authToken, idTestappApp, primitive.NewObjectID().Hex(), http.StatusNotFound, `{"error":"channel not found"}`},
		"other owner":        {authTokenSecondUser, idTestappApp, idStableChannel, http.StatusNotFound, `{"error":"app_name not found in apps_meta collection"}`},
		"team user channel":  {teamUserToken, idTestappApp, idNightlyChannel, http.StatusForbidden, `{"error":"you don't have access to this channel"}`},
		"invalid channel id": {authToken, idTestappApp, "nope", http.StatusBadRequest, `{"error":"Invalid channel ID format"}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := serveRegenerateDownloadToken(t, tc.token, tc.appID, tc.channelID)
			assert.Equal(t, tc.wantCode, w.Code)
			assert.Equal(t, tc.wantBody, w.Body.String())
		})
	}

	w := serveRegenerateDownloadToken(t, teamUserToken, idTestappApp, idStableChannel)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestListDownloadTokens(t *testing.T) {
	cleanupDownloadTokens(t)
	regenerateDownloadToken(t, idTestappApp, idStableChannel)

	for name, token := range map[string]string{"admin": authToken, "team user": teamUserToken} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "/download-tokens/list", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			privateDownloadRouter().ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())

			assert.NotContains(t, w.Body.String(), `"token"`)
			assert.NotContains(t, w.Body.String(), "token_hash")

			var response struct {
				DownloadTokens []model.DownloadTokenListItem `json:"download_tokens"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
			require.Len(t, response.DownloadTokens, 1)
			item := response.DownloadTokens[0]
			assert.Equal(t, idTestappApp, item.AppID.Hex())
			assert.Equal(t, "testapp", item.AppName)
			assert.Equal(t, idStableChannel, item.ChannelID.Hex())
			assert.Equal(t, "stable", item.ChannelName)
			assert.True(t, strings.HasPrefix(item.TokenPrefix, utils.DownloadTokenPrefix))
		})
	}

	req, err := http.NewRequest("GET", "/download-tokens/list", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+authTokenSecondUser)
	w := httptest.NewRecorder()
	privateDownloadRouter().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, `{"download_tokens":[]}`, w.Body.String())
}

func TestPrivateDownloadAccess(t *testing.T) {
	cleanupDownloadTokens(t)
	stableKey := uploadPrivateVersion(t, "9.0.0.1", "stable")
	nightlyKey := uploadPrivateVersion(t, "9.0.0.2", "nightly")
	stableToken := regenerateDownloadToken(t, idTestappApp, idStableChannel)
	nightlyToken := regenerateDownloadToken(t, idTestappApp, idNightlyChannel)

	notFound := serveDownload(t, "testapp-admin/stable/missing.dmg", nil)
	require.Equal(t, http.StatusNotFound, notFound.Code)

	denied := map[string]struct {
		key     string
		headers map[string]string
	}{
		"anonymous":                 {stableKey, nil},
		"token of another channel":  {stableKey, map[string]string{utils.DownloadTokenHeader: nightlyToken}},
		"unknown token":             {stableKey, map[string]string{utils.DownloadTokenHeader: utils.DownloadTokenPrefix + "deadbeef"}},
		"download token as bearer":  {stableKey, map[string]string{"Authorization": "Bearer " + stableToken}},
		"api token":                 {stableKey, map[string]string{"Authorization": "Bearer " + utils.APITokenPrefix + "deadbeef"}},
		"jwt of another owner":      {stableKey, map[string]string{"Authorization": "Bearer " + authTokenSecondUser}},
		"team user, channel denied": {nightlyKey, map[string]string{"Authorization": "Bearer " + teamUserToken}},
	}
	for name, tc := range denied {
		t.Run("denied "+name, func(t *testing.T) {
			w := serveDownload(t, tc.key, tc.headers)
			assert.Equal(t, notFound.Code, w.Code)
			assert.Equal(t, notFound.Body.String(), w.Body.String())
		})
	}

	redirected := map[string]struct {
		key     string
		headers map[string]string
	}{
		"stable token":  {stableKey, map[string]string{utils.DownloadTokenHeader: stableToken}},
		"nightly token": {nightlyKey, map[string]string{utils.DownloadTokenHeader: nightlyToken}},
	}
	for name, tc := range redirected {
		t.Run("redirect "+name, func(t *testing.T) {
			w := serveDownload(t, tc.key, tc.headers)
			assert.Equal(t, http.StatusFound, w.Code, w.Body.String())
			assert.NotEmpty(t, w.Header().Get("Location"))
		})
	}

	jsonResponses := map[string]struct {
		key   string
		token string
	}{
		"admin":             {stableKey, authToken},
		"admin, nightly":    {nightlyKey, authToken},
		"team user, stable": {stableKey, teamUserToken},
	}
	for name, tc := range jsonResponses {
		t.Run("json "+name, func(t *testing.T) {
			w := serveDownload(t, tc.key, map[string]string{"Authorization": "Bearer " + tc.token})
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var response map[string]string
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
			assert.NotEmpty(t, response["download_url"])
		})
	}

	setTestappDownloadMode(t, utils.DownloadModeUnlisted)
	t.Cleanup(func() { setTestappDownloadMode(t, utils.DownloadModeStrict) })

	w := serveDownload(t, stableKey, nil)
	assert.Equal(t, http.StatusFound, w.Code, w.Body.String())
	w = serveDownload(t, stableKey, map[string]string{"Authorization": "Bearer " + authToken})
	assert.Equal(t, http.StatusOK, w.Code, "a JWT with access keeps getting JSON in unlisted mode")
	w = serveDownload(t, "testapp-admin/stable/missing.dmg", nil)
	assert.Equal(t, http.StatusNotFound, w.Code, "unlisted mode must not open keys that belong to no artifact")
}

func serveVersionCheck(t *testing.T, path string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	router := gin.Default()
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/checkVersion", func(c *gin.Context) { h.FindLatestVersion(c) })
	router.GET("/apps/latest", func(c *gin.Context) { h.FetchLatestVersionOfApp(c) })

	req, err := http.NewRequest("GET", path, nil)
	require.NoError(t, err)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func checkVersionPath(appName, channel string) string {
	return fmt.Sprintf("/checkVersion?app_name=%s&version=0.0.1.137&channel=%s&platform=universalPlatform&arch=universalArch&owner=admin", appName, channel)
}

// TestPrivateVersionCheckAccess covers the read paths that tell a client what to download: for a strict app they
// must answer exactly as they do for an app that does not exist, and the response cache must not leak past that.
func TestPrivateVersionCheckAccess(t *testing.T) {
	cleanupDownloadTokens(t)
	versionID := uploadVersionToChannelAsAdminPublished(t, "testapp", "9.5.0.1", "stable", true)
	t.Cleanup(func() {
		if w := serveDeleteVersion(t, authToken, versionID); w.Code != http.StatusOK {
			t.Errorf("cleanup of version %s: %s", versionID, w.Body.String())
		}
	})
	token := regenerateDownloadToken(t, idTestappApp, idStableChannel)
	tokenHeader := map[string]string{utils.DownloadTokenHeader: token}

	unknownApp := serveVersionCheck(t, checkVersionPath("nosuchapp", "stable"), nil)
	unknownLatest := serveVersionCheck(t, "/apps/latest?app_name=nosuchapp&channel=stable&owner=admin", nil)

	assertLooksUnknown := func(t *testing.T, w, unknown *httptest.ResponseRecorder, what string) {
		t.Helper()
		assert.Equal(t, unknown.Code, w.Code, what)
		assert.Equal(t, unknown.Body.String(), w.Body.String(), what)
	}

	t.Run("anonymous is answered as an unknown app", func(t *testing.T) {
		assertLooksUnknown(t, serveVersionCheck(t, checkVersionPath("testapp", "stable"), nil), unknownApp, "checkVersion")
		assertLooksUnknown(t, serveVersionCheck(t, "/apps/latest?app_name=testapp&channel=stable&owner=admin", nil), unknownLatest, "apps/latest")
	})

	t.Run("wrong credentials are answered as an unknown app", func(t *testing.T) {
		nightlyToken := regenerateDownloadToken(t, idTestappApp, idNightlyChannel)
		cases := map[string]struct {
			channel string
			headers map[string]string
		}{
			"token of another channel":   {"stable", map[string]string{utils.DownloadTokenHeader: nightlyToken}},
			"unknown token":              {"stable", map[string]string{utils.DownloadTokenHeader: "fnd_nope"}},
			"jwt of another owner":       {"stable", map[string]string{"Authorization": "Bearer " + authTokenSecondUser}},
			"team user, channel denied":  {"nightly", map[string]string{"Authorization": "Bearer " + teamUserToken}},
			"no credential on a channel": {"nightly", nil},
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				assertLooksUnknown(t, serveVersionCheck(t, checkVersionPath("testapp", tc.channel), tc.headers), unknownApp, name)
			})
		}
	})

	t.Run("token of the channel is served", func(t *testing.T) {
		w := serveVersionCheck(t, checkVersionPath("testapp", "stable"), tokenHeader)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var response map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		assert.Contains(t, response, "update_available")
	})

	t.Run("a private app is never cached", func(t *testing.T) {
		if !viper.GetBool("PERFORMANCE_MODE") || redisClient == nil {
			t.Skip("this needs PERFORMANCE_MODE and Redis")
		}
		require.Equal(t, http.StatusOK, serveVersionCheck(t, checkVersionPath("testapp", "stable"), tokenHeader).Code)

		// A cached response would be served to whoever asks for the same key next, credential or not.
		keys, err := redisClient.Keys(context.Background(), "owner=admin&app_name=testapp&*").Result()
		require.NoError(t, err)
		assert.Empty(t, keys, "a private app must not reach the response cache")

		assertLooksUnknown(t, serveVersionCheck(t, checkVersionPath("testapp", "stable"), nil), unknownApp, "after a token request")
	})

	t.Run("a denied request is not counted as a client", func(t *testing.T) {
		if redisClient == nil {
			t.Skip("telemetry needs Redis")
		}
		deviceID := "denied-device-" + primitive.NewObjectID().Hex()
		headers := map[string]string{"X-Device-ID": deviceID}
		require.Equal(t, unknownApp.Code, serveVersionCheck(t, checkVersionPath("testapp", "stable"), headers).Code)

		clientsKey := fmt.Sprintf("stats:admin:testapp:unique_clients:%s", time.Now().UTC().Format("2006-01-02"))
		member, err := redisClient.SIsMember(context.Background(), clientsKey, deviceID).Result()
		require.NoError(t, err)
		assert.False(t, member, "a denied request must not reach telemetry")
	})

	t.Run("changing the mode takes effect without waiting for the cache to expire", func(t *testing.T) {
		setTestappDownloadMode(t, utils.DownloadModeUnlisted)
		w := serveVersionCheck(t, checkVersionPath("testapp", "stable"), nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())

		setTestappDownloadMode(t, utils.DownloadModeStrict)
		assertLooksUnknown(t, serveVersionCheck(t, checkVersionPath("testapp", "stable"), nil), unknownApp, "after switching back to strict")
	})
}

func TestPrivateDownloadBackfill(t *testing.T) {
	key := uploadPrivateVersion(t, "9.0.0.3", "stable")
	ctx := context.Background()
	appOID, err := primitive.ObjectIDFromHex(idTestappApp)
	require.NoError(t, err)
	mode, _ := appDownloadMode(t, idTestappApp)
	t.Cleanup(func() {
		mongoDatabase.Collection("apps_meta").UpdateOne(context.Background(), bson.M{"_id": appOID}, bson.M{"$set": bson.M{"download_mode": mode}})
	})

	_, err = mongoDatabase.Collection("apps").UpdateOne(ctx, bson.M{"artifacts.s3_key": key}, bson.M{"$unset": bson.M{"artifacts.$.s3_key": ""}})
	require.NoError(t, err)
	_, err = mongoDatabase.Collection("apps_meta").UpdateOne(ctx, bson.M{"_id": appOID}, bson.M{"$unset": bson.M{"download_mode": ""}, "$set": bson.M{"cdn_edge": true}})
	require.NoError(t, err)

	w := serveDownload(t, key, map[string]string{"Authorization": "Bearer " + authToken})
	assert.Equal(t, http.StatusNotFound, w.Code, "an artifact without s3_key is not resolvable before the migration")

	for run := 1; run <= 2; run++ {
		require.NoError(t, mongod.RunMigrationsUp(client, configDB.Database), "run %d", run)

		count, err := mongoDatabase.Collection("apps").CountDocuments(ctx, bson.M{"artifacts.s3_key": key})
		require.NoError(t, err)
		assert.Equal(t, int64(1), count, "run %d", run)

		backfilledMode, ok := appDownloadMode(t, idTestappApp)
		assert.True(t, ok, "run %d", run)
		assert.Equal(t, utils.DefaultDownloadMode(viper.GetViper()), backfilledMode, "run %d", run)

		var app model.App
		require.NoError(t, mongoDatabase.Collection("apps_meta").FindOne(ctx, bson.M{"_id": appOID}).Decode(&app))
		assert.False(t, app.CdnEdge, "run %d: private apps must not keep cdn_edge", run)
	}

	w = serveDownload(t, key, map[string]string{"Authorization": "Bearer " + authToken})
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func serveListReportGroups(token, rawQuery string) *httptest.ResponseRecorder {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/reports/groups", utils.CheckPermission(utils.PermissionDownload, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		h.ListReportGroups(c)
	})

	url := "/reports/groups"
	if rawQuery != "" {
		url += "?" + rawQuery
	}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func serveListReportBlobs(token, groupHash string) *httptest.ResponseRecorder {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/reports/groups/:groupHash/blobs", utils.CheckPermission(utils.PermissionDownload, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		h.ListReportGroupBlobs(c)
	})

	req, _ := http.NewRequest("GET", "/reports/groups/"+groupHash+"/blobs", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// ============================================================================
// Private apps with feed updaters (sparkle, velopack, electron-builder): feeds
// are materialized into the private bucket and read through the /download gate,
// in the path form that feed updaters resolve sibling files against.
// ============================================================================

func privateFeedRouter() *gin.Engine {
	router := gin.Default()
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/download", func(c *gin.Context) { h.DownloadArtifact(c) })
	router.GET("/download/*key", func(c *gin.Context) { h.DownloadArtifact(c) })
	router.GET("/checkVersion", func(c *gin.Context) { h.FindLatestVersion(c) })
	router.GET("/velopack/:owner/:app/:platform/:arch/*feed", func(c *gin.Context) { h.FindVelopackFeed(c) })
	return router
}

// servePrivateFeed accepts an absolute API link too: only its path and query reach the router.
func servePrivateFeed(t *testing.T, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	parsed, err := url.Parse(target)
	require.NoError(t, err)
	req, err := http.NewRequest("GET", parsed.RequestURI(), nil)
	require.NoError(t, err)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	privateFeedRouter().ServeHTTP(w, req)
	return w
}

func followPresigned(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	location := w.Header().Get("Location")
	require.Empty(t, utils.PrivateObjectKey(location), "must redirect to storage, not to another /download hop: %s", location)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(location)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "presigned GET %s: %s", location, body)
	return string(body)
}

func TestPrivateFeedUpdaters(t *testing.T) {
	const app = "privatefeedapp"
	cleanupUpdaterApp(t, app)
	defer cleanupUpdaterApp(t, app)
	router := updaterFlowRouter()

	w := doUpdaterRequest(t, router, "/app/create", fmt.Sprintf(`{"app": "%s", "private": "true"}`, app), nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var created map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	appID := created["createAppResult.Created"]
	require.NotEmpty(t, appID)
	t.Cleanup(func() {
		oid, _ := primitive.ObjectIDFromHex(appID)
		mongoDatabase.Collection("download_tokens").DeleteMany(context.Background(), bson.M{"app_id": oid})
	})
	mode, _ := appDownloadMode(t, appID)
	require.Equal(t, utils.DownloadModeStrict, mode)

	nightly := map[string]string{utils.DownloadTokenHeader: regenerateDownloadToken(t, appID, idNightlyChannel)}
	stable := map[string]string{utils.DownloadTokenHeader: regenerateDownloadToken(t, appID, idStableChannel)}

	ids := map[string]string{}
	upload := func(version, platform, updater string, files []updaterFeedFile) {
		t.Helper()
		payload := fmt.Sprintf(`{"app_name":"%s","version":"%s","channel":"nightly","publish":true,"critical":false,"platform":"%s","arch":"universalArch","updater":"%s","changelog":"notes %s"}`,
			app, version, platform, updater, version)
		w := doUpdaterRequest(t, router, "/upload", payload, files)
		require.Equal(t, http.StatusOK, w.Code, "upload %s %s: %s", updater, version, w.Body.String())
		var resp map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		id, _ := resp["uploadResult.Uploaded"].(string)
		require.NotEmpty(t, id)
		ids[version] = id
	}

	upload("1.0.0", "macos", "sparkle", []updaterFeedFile{
		{name: "appcast.nightly.xml", content: []byte(`<?xml version="1.0" standalone="yes"?>
<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel><title>privatefeedapp</title>
<item><title>1.0.0</title><sparkle:version>1</sparkle:version><sparkle:shortVersionString>1.0.0</sparkle:shortVersionString>
<enclosure url="http://orig/privatefeedapp-1.0.0.zip" length="100" type="application/octet-stream" sparkle:edSignature="SIG=="/></item></channel></rss>`)},
		{name: "privatefeedapp-1.0.0.zip", content: []byte("sparkle zip payload")},
	})
	for _, version := range []string{"2.0.0", "2.0.1"} {
		nupkg := fmt.Sprintf("privatefeedapp-%s-full.nupkg", version)
		upload(version, "windows", "velopack", []updaterFeedFile{
			{name: "releases.nightly.json", content: []byte(fmt.Sprintf(`{"Assets":[{"Type":"Full","FileName":"%s","SHA1":"a","SHA256":"b","Size":100}]}`, nupkg))},
			{name: nupkg, content: []byte("velopack nupkg payload " + version)},
			{name: "privatefeedapp-nightly-Setup.exe", content: []byte("velopack installer")},
		})
	}
	for _, version := range []string{"3.0.0", "3.0.1"} {
		zip := fmt.Sprintf("privatefeedapp-%s-mac.zip", version)
		upload(version, "macosSquirrel", "electron-builder", []updaterFeedFile{
			{name: "latest-mac.yml", content: []byte("version: " + version + "\npath: " + zip + "\n")},
			{name: zip, content: []byte("electron zip payload " + version)},
			{name: zip + ".blockmap", content: []byte("blockmap " + version)},
		})
	}

	presignedClient, err := utils.NewStorageFactory(viper.GetViper()).CreateStorageClient()
	require.NoError(t, err)
	_, presignedSupported := presignedClient.(storage.PresignedUploader)

	sparkleFeed := "sparkle/admin/privatefeedapp/macos/universalArch/appcast.nightly.xml"
	velopackDir := "velopack/admin/privatefeedapp/windows/universalArch"
	velopackFeed := velopackDir + "/releases.nightly.json"
	feeds := []string{sparkleFeed, velopackFeed}

	t.Run("feeds stay out of the public bucket", func(t *testing.T) {
		storageClient, err := utils.NewStorageFactory(viper.GetViper()).CreateStorageClient()
		require.NoError(t, err)
		stat, ok := storageClient.(interface {
			GetObjectETag(ctx context.Context, bucketName, objectKey string) (string, bool, error)
		})
		require.True(t, ok, "storage driver %q cannot stat objects", viper.GetString("STORAGE_DRIVER"))
		for _, key := range append(feeds, velopackDir+"/privatefeedapp-nightly-Setup.exe") {
			_, exists, err := stat.GetObjectETag(context.Background(), viper.GetString("S3_BUCKET_NAME"), key)
			require.NoError(t, err)
			assert.False(t, exists, "%s must not be in the public bucket", key)
		}
		for _, key := range feeds {
			_, exists, err := stat.GetObjectETag(context.Background(), viper.GetString("S3_BUCKET_NAME_PRIVATE"), key)
			require.NoError(t, err)
			assert.True(t, exists, "%s must be materialized into the private bucket", key)
		}
		_, exists, err := stat.GetObjectETag(context.Background(), viper.GetString("S3_BUCKET_NAME_PRIVATE"), velopackDir+"/privatefeedapp-nightly-Setup.exe")
		require.NoError(t, err)
		assert.False(t, exists, "no flat installer copy for a private app: no artifact record could serve it")
	})

	t.Run("strict denies a missing or foreign token like an unknown key", func(t *testing.T) {
		unknown := servePrivateFeed(t, "/download/sparkle/admin/privatefeedapp/macos/universalArch/missing.xml", nightly)
		require.Equal(t, http.StatusNotFound, unknown.Code)
		for _, key := range feeds {
			for name, headers := range map[string]map[string]string{"anonymous": nil, "stable token": stable} {
				w := servePrivateFeed(t, "/download/"+key, headers)
				assert.Equal(t, unknown.Code, w.Code, "%s %s", name, key)
				assert.Equal(t, unknown.Body.String(), w.Body.String(), "%s %s", name, key)
			}
		}
		w := servePrivateFeed(t, "/velopack/admin/privatefeedapp/windows/universalArch/privatefeedapp-2.0.0-full.nupkg", nil)
		assert.Equal(t, http.StatusNotFound, w.Code)
		w = servePrivateFeed(t, "/checkVersion?app_name=privatefeedapp&version=3.0.0&channel=nightly&platform=macosSquirrel&arch=universalArch&owner=admin&updater=electron-builder", nil)
		assert.NotEqual(t, http.StatusFound, w.Code, w.Body.String())
	})

	t.Run("sparkle appcast and its enclosure", func(t *testing.T) {
		items := parseAppcastItems(t, followPresigned(t, servePrivateFeed(t, "/download/"+sparkleFeed, nightly)))
		require.Contains(t, items, "1")
		enclosure := items["1"].SelectElement("enclosure").SelectAttrValue("url", "")
		require.NotEmpty(t, utils.PrivateObjectKey(enclosure), "enclosure must point at the /download gate: %s", enclosure)
		assert.Equal(t, "sparkle zip payload", followPresigned(t, servePrivateFeed(t, enclosure, nightly)))
		assert.Equal(t, http.StatusNotFound, servePrivateFeed(t, enclosure, nil).Code)
	})

	t.Run("velopack mode 1 resolves packages next to the feed", func(t *testing.T) {
		assets := parseVelopackFeed(t, followPresigned(t, servePrivateFeed(t, "/download/"+velopackFeed+"?localVersion=2.0.0&id=privatefeedapp", nightly)))
		require.Contains(t, assets, "2.0.0")
		require.Contains(t, assets, "2.0.1")
		assert.Equal(t, "velopack nupkg payload 2.0.1", followPresigned(t, servePrivateFeed(t, "/download/"+velopackDir+"/"+assets["2.0.1"].FileName, nightly)))
	})

	t.Run("velopack mode 2 presigns packages directly", func(t *testing.T) {
		w := servePrivateFeed(t, "/velopack/admin/privatefeedapp/windows/universalArch/releases.nightly.json", nightly)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assets := parseVelopackFeed(t, w.Body.String())
		require.Contains(t, assets, "2.0.1")
		w = servePrivateFeed(t, "/velopack/admin/privatefeedapp/windows/universalArch/"+assets["2.0.1"].FileName, nightly)
		assert.Equal(t, "velopack nupkg payload 2.0.1", followPresigned(t, w))
	})

	t.Run("a velopack feed named for another channel is rejected", func(t *testing.T) {
		nupkg := updaterFeedFile{name: "privatefeedapp-2.1.0-full.nupkg", content: []byte("velopack nupkg payload 2.1.0")}
		feed := updaterFeedFile{name: "releases.nightly.json", content: []byte(`{"Assets":[{"Type":"Full","FileName":"privatefeedapp-2.1.0-full.nupkg","SHA1":"a","SHA256":"b","Size":100}]}`)}
		payload := `{"app_name":"privatefeedapp","version":"2.1.0","channel":"stable","publish":true,"platform":"windows","arch":"universalArch","updater":"velopack"}`

		w := doUpdaterRequest(t, router, "/upload", payload, []updaterFeedFile{feed, nupkg})
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "releases.nightly.json must be releases.stable.json")

		if presignedSupported {
			w = doPresignedInit(t, router, authToken, payload, presignedManifest([]updaterFeedFile{nupkg}), []updaterFeedFile{feed})
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "releases.nightly.json must be releases.stable.json")
		}

		update := fmt.Sprintf(`{"id":"%s","app_name":"privatefeedapp","version":"2.0.0","publish":true,"platform":"windows","arch":"universalArch","updater":"velopack"}`, ids["2.0.0"])
		feed.name = "releases.stable.json"
		w = doUpdaterRequest(t, router, "/apps/update", update, []updaterFeedFile{feed, {name: "privatefeedapp-2.0.0-full.nupkg", content: []byte("x")}})
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "releases.stable.json must be releases.nightly.json")
	})

	t.Run("electron-builder yml and siblings in path form", func(t *testing.T) {
		w := servePrivateFeed(t, "/checkVersion?app_name=privatefeedapp&version=3.0.0&channel=nightly&platform=macosSquirrel&arch=universalArch&owner=admin&updater=electron-builder", nightly)
		require.Equal(t, http.StatusFound, w.Code, w.Body.String())
		yml, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		require.Equal(t, "/download/electron-builder/privatefeedapp-admin/3.0.1/nightly/macosSquirrel/universalArch/latest-mac.yml", yml.Path)

		w = servePrivateFeed(t, "/checkVersion?app_name=privatefeedapp&version=3.0.0&channel=nightly&platform=macosSquirrel&arch=universalArch&owner=admin&updater=manual", nightly)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var response map[string]interface{}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		assert.Equal(t, yml.String(), response["update_url_yml"])

		// electron-updater: the yml with its noCache query, the installer and new blockmap next to it,
		// and the old blockmap from the yml path with the version swapped.
		assert.Equal(t, "version: 3.0.1\npath: privatefeedapp-3.0.1-mac.zip\n", followPresigned(t, servePrivateFeed(t, yml.String()+"?noCache=1a2b", nightly)))
		sibling := func(name string) string { return yml.ResolveReference(&url.URL{Path: name}).String() }
		assert.Equal(t, "electron zip payload 3.0.1", followPresigned(t, servePrivateFeed(t, sibling("privatefeedapp-3.0.1-mac.zip"), nightly)))
		assert.Equal(t, "blockmap 3.0.1", followPresigned(t, servePrivateFeed(t, sibling("privatefeedapp-3.0.1-mac.zip.blockmap"), nightly)))
		oldBlockmap := strings.Replace(sibling("privatefeedapp-3.0.0-mac.zip.blockmap"), "/3.0.1/", "/3.0.0/", 1)
		assert.Equal(t, "blockmap 3.0.0", followPresigned(t, servePrivateFeed(t, oldBlockmap, nightly)))
	})

	sparkleAppcast := func(build, version, zip string) updaterFeedFile {
		return updaterFeedFile{name: "appcast.nightly.xml", content: []byte(fmt.Sprintf(`<?xml version="1.0" standalone="yes"?>
<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0"><channel><title>privatefeedapp</title>
<item><title>%[2]s</title><sparkle:version>%[1]s</sparkle:version><sparkle:shortVersionString>%[2]s</sparkle:shortVersionString>
<enclosure url="http://orig/%[3]s" length="100" type="application/octet-stream" sparkle:edSignature="SIG=="/></item></channel></rss>`, build, version, zip))}
	}

	// The appcast key is shared by every version of the channel, so presigned init and complete
	// must not take it for another version's file; a reused archive name must be refused.
	t.Run("sparkle presigned upload shares the appcast and refuses a reused archive", func(t *testing.T) {
		zip := updaterFeedFile{name: "privatefeedapp-1.0.1.zip", content: []byte("sparkle zip payload 1.0.1")}
		payload := `{"app_name":"privatefeedapp","version":"1.0.1","channel":"nightly","publish":true,"platform":"macos","arch":"universalArch","updater":"sparkle"}`
		if presignedSupported {
			upload := presignedInitOK(t, router, payload, []updaterFeedFile{zip}, []updaterFeedFile{sparkleAppcast("2", "1.0.1", zip.name)})
			status, body := putPresigned(t, upload, zip.name, zip.content)
			require.Equal(t, http.StatusOK, status, body)
			w := doPresignedComplete(t, router, authToken, upload.UploadID)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		} else {
			// Later subtests need version 1.0.1 whichever way it is uploaded.
			upload("1.0.1", "macos", "sparkle", []updaterFeedFile{sparkleAppcast("2", "1.0.1", zip.name), zip})
		}

		items := parseAppcastItems(t, followPresigned(t, servePrivateFeed(t, "/download/"+sparkleFeed, nightly)))
		require.Contains(t, items, "1")
		require.Contains(t, items, "2")
		enclosure := items["2"].SelectElement("enclosure").SelectAttrValue("url", "")
		assert.Equal(t, "sparkle zip payload 1.0.1", followPresigned(t, servePrivateFeed(t, enclosure, nightly)))

		reused := updaterFeedFile{name: "privatefeedapp-1.0.0.zip", content: []byte("other bytes")}
		payload = `{"app_name":"privatefeedapp","version":"1.0.2","channel":"nightly","publish":true,"platform":"macos","arch":"universalArch","updater":"sparkle"}`
		feed := sparkleAppcast("3", "1.0.2", reused.name)
		if presignedSupported {
			w := doPresignedInit(t, router, authToken, payload, presignedManifest([]updaterFeedFile{reused}), []updaterFeedFile{feed})
			assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "privatefeedapp-1.0.0.zip is already stored for version 1.0.0")
		}
		w := doUpdaterRequest(t, router, "/upload", payload, []updaterFeedFile{feed, reused})
		assert.Equal(t, http.StatusConflict, w.Code, w.Body.String())

		items = parseAppcastItems(t, followPresigned(t, servePrivateFeed(t, "/download/"+sparkleFeed, nightly)))
		enclosure = items["1"].SelectElement("enclosure").SelectAttrValue("url", "")
		assert.Equal(t, "sparkle zip payload", followPresigned(t, servePrivateFeed(t, enclosure, nightly)), "1.0.0 archive must keep its bytes")
	})

	t.Run("publishing toggles rematerialize the private sparkle appcast", func(t *testing.T) {
		toggle := func(publish bool) {
			payload := fmt.Sprintf(`{"id":"%s","app_name":"privatefeedapp","version":"1.0.0","channel":"nightly","publish":%v,"platform":"macos","arch":"universalArch"}`, ids["1.0.0"], publish)
			w := doUpdaterRequest(t, router, "/apps/update", payload, nil)
			require.Equal(t, http.StatusOK, w.Code, "publish=%v: %s", publish, w.Body.String())
		}
		toggle(false)
		items := parseAppcastItems(t, followPresigned(t, servePrivateFeed(t, "/download/"+sparkleFeed, nightly)))
		assert.NotContains(t, items, "1", "unpublished 1.0.0 must leave the private appcast")
		toggle(true)
		items = parseAppcastItems(t, followPresigned(t, servePrivateFeed(t, "/download/"+sparkleFeed, nightly)))
		assert.Contains(t, items, "1", "republished 1.0.0 must return to the private appcast")
	})

	t.Run("deleting a version rematerializes the private velopack feed", func(t *testing.T) {
		w := doUpdaterDelete(t, router, "/apps/delete?id="+ids["2.0.1"])
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assets := parseVelopackFeed(t, followPresigned(t, servePrivateFeed(t, "/download/"+velopackFeed, nightly)))
		assert.Contains(t, assets, "2.0.0")
		assert.NotContains(t, assets, "2.0.1")
	})

	// The dashboard sends no channel, platform or arch; app-wide discovery after the delete
	// would no longer find a feed whose last package was removed, leaving it stale.
	t.Run("deleting the last package of a feed rewrites that feed", func(t *testing.T) {
		oid, err := primitive.ObjectIDFromHex(ids["2.0.0"])
		require.NoError(t, err)
		var version model.SpecificApp
		require.NoError(t, mongoDatabase.Collection("apps").FindOne(context.Background(), bson.M{"_id": oid}).Decode(&version))
		index := -1
		for i, artifact := range version.Artifacts {
			if artifact.Velopack != nil {
				index = i
			}
		}
		require.NotEqual(t, -1, index, "precondition: 2.0.0 holds the last velopack package")

		payload := fmt.Sprintf(`{"id":"%s","app_name":"privatefeedapp","version":"2.0.0","artifacts_to_delete":["%d"]}`, ids["2.0.0"], index)
		w := doUpdaterRequest(t, router, "/artifact/delete", payload, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assets := parseVelopackFeed(t, followPresigned(t, servePrivateFeed(t, "/download/"+velopackFeed, nightly)))
		assert.Empty(t, assets, "the feed must no longer list the deleted package")
	})

	// The request's channel, platform and arch are not checked against the artifact, so the
	// feed to rewrite comes from the stored version.
	t.Run("a tuple named in the request does not replace the deleted artifact's own feed", func(t *testing.T) {
		appOID, err := primitive.ObjectIDFromHex(appID)
		require.NoError(t, err)
		var version model.SpecificApp
		require.NoError(t, mongoDatabase.Collection("apps").FindOne(context.Background(), bson.M{"app_id": appOID, "version": "1.0.1"}).Decode(&version))
		index := -1
		for i, artifact := range version.Artifacts {
			if artifact.Sparkle != nil {
				index = i
			}
		}
		require.NotEqual(t, -1, index, "precondition: 1.0.1 holds a sparkle archive")

		payload := fmt.Sprintf(`{"id":"%s","app_name":"privatefeedapp","version":"1.0.1","channel":"stable","platform":"windows","arch":"universalArch","artifacts_to_delete":["%d"]}`, version.ID.Hex(), index)
		w := doUpdaterRequest(t, router, "/artifact/delete", payload, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		items := parseAppcastItems(t, followPresigned(t, servePrivateFeed(t, "/download/"+sparkleFeed, nightly)))
		assert.NotContains(t, items, "2", "the nightly appcast must drop the deleted 1.0.1 archive")
		assert.Contains(t, items, "1")
	})

	t.Run("unlisted opens the feeds without a token", func(t *testing.T) {
		w := serveAppForm(t, authToken, "/app/update", fmt.Sprintf(`{"id": "%s", "app": "%s", "tuf": "false", "download_mode": "unlisted"}`, appID, app))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		for _, key := range feeds {
			assert.NotEmpty(t, followPresigned(t, servePrivateFeed(t, "/download/"+key, nil)), key)
		}
		w = servePrivateFeed(t, "/download/sparkle/admin/privatefeedapp/macos/universalArch/missing.xml", nil)
		assert.Equal(t, http.StatusNotFound, w.Code)

		upload("2.0.2", "windows", "velopack", []updaterFeedFile{
			{name: "releases.nightly.json", content: []byte(`{"Assets":[{"Type":"Full","FileName":"privatefeedapp-2.0.2-full.nupkg","SHA1":"a","SHA256":"b","Size":100}]}`)},
			{name: "privatefeedapp-2.0.2-full.nupkg", content: []byte("velopack nupkg payload 2.0.2")},
		})
		w = servePrivateFeed(t, "/velopack/admin/privatefeedapp/windows/universalArch/releases.nightly.json", nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assets := parseVelopackFeed(t, w.Body.String())
		require.Contains(t, assets, "2.0.2", "velopack mode 2 feed without a token")
		w = servePrivateFeed(t, "/velopack/admin/privatefeedapp/windows/universalArch/"+assets["2.0.2"].FileName, nil)
		assert.Equal(t, "velopack nupkg payload 2.0.2", followPresigned(t, w), "velopack mode 2 package without a token")
		assert.Equal(t, "velopack nupkg payload 2.0.2", followPresigned(t, servePrivateFeed(t, "/download/"+velopackDir+"/"+assets["2.0.2"].FileName, nil)), "velopack mode 1 package without a token")
	})
}

func TestReportGroupsAdminScopingAndFilters(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "admin_filter_unique"
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-adminfilter", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)).Code)

	w := serveListReportGroups(authToken, "app="+name+"&reason="+reason+"&type="+rpType+"&page=1&limit=5")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var resp model.PaginatedReportGroups
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, int64(1), resp.Total, "unique reason filter must narrow to exactly one group")
	assert.Equal(t, int64(1), resp.Page)
	assert.Equal(t, int64(5), resp.Limit)
	require.Len(t, resp.Items, 1)
	assert.Equal(t, reason, resp.Items[0].Event.Reason)
	assert.NotContains(t, w.Body.String(), `"owner"`, "owner must not be serialized")
}

func TestReportGroupsTeamUserAllowedAndDenied(t *testing.T) {
	flushReportRateLimits(t)

	// Allowed: a group under testapp (admin owner, in the team user's allowed_apps).
	testappKey := reportKeyForApp(t, idTestappApp)
	testappName := reportAppName(t, idTestappApp)
	allowedReason := "team_allowed"
	require.Equal(t, http.StatusAccepted, ingestWithKey(testappKey, "dev-team-allowed", reportBody(testappName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, allowedReason)).Code)

	// Denied: a group under "public testapp" (same owner, NOT in allowed_apps).
	publicKey := reportKeyForApp(t, idPublicTestappApp)
	publicName := reportAppName(t, idPublicTestappApp)
	deniedReason := "team_denied"
	require.Equal(t, http.StatusAccepted, ingestWithKey(publicKey, "dev-team-denied", reportBody(publicName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, deniedReason)).Code)

	wAllowed := serveListReportGroups(teamUserToken, "reason="+allowedReason)
	require.Equal(t, http.StatusOK, wAllowed.Code, wAllowed.Body.String())
	var allowed model.PaginatedReportGroups
	require.NoError(t, json.Unmarshal(wAllowed.Body.Bytes(), &allowed))
	assert.Equal(t, int64(1), allowed.Total, "team user must see groups of an allowed app")

	wDenied := serveListReportGroups(teamUserToken, "reason="+deniedReason)
	require.Equal(t, http.StatusOK, wDenied.Code, wDenied.Body.String())
	var denied model.PaginatedReportGroups
	require.NoError(t, json.Unmarshal(wDenied.Body.Bytes(), &denied))
	assert.Equal(t, int64(0), denied.Total, "team user must not see groups of a non-allowed app")
}

func TestReportGroupBlobsPresigned(t *testing.T) {
	// Reuses the blob stored by TestReportDetailsStored.
	name := reportAppName(t, idTestappApp)
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, "details_stored")

	w := serveListReportBlobs(authToken, hash)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var resp struct {
		Items []map[string]interface{} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.GreaterOrEqual(t, len(resp.Items), 1)

	item := resp.Items[0]
	url, _ := item["url"].(string)
	assert.True(t, strings.HasPrefix(url, "http"), "presigned url must be resolvable, got %q", url)

	_, hasOwner := item["owner"]
	assert.False(t, hasOwner, "owner must be absent from blob JSON")
	storage, _ := item["storage"].(map[string]interface{})
	require.NotNil(t, storage)
	_, hasBucket := storage["bucket"]
	assert.False(t, hasBucket, "storage.bucket must be absent from blob JSON")
}

func TestReportGroupBlobsCrossOwnerEmpty(t *testing.T) {
	flushReportRateLimits(t)

	// Second owner stores a blob under an app the admin does not own.
	appID := createReportEnabledApp(t, authTokenSecondUser, "owner2reports")
	key := reportKeyForApp(t, appID)
	reason := "cross_owner_blob"
	hash := computeReportGroupHash("owner2reports", rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	payload := gzipBase64(t, []byte(`{"secret":"owner2"}`))
	body := reportBodyWithDetails("owner2reports", reason, "gzip+base64", "application/json", payload)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-cross-owner", body).Code)
	require.Equal(t, int64(1), countReportBlobDocs(t, appID, hash))

	// Admin requests the same hash -> no cross-owner leak.
	w := serveListReportBlobs(authToken, hash)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Items []map[string]interface{} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Empty(t, resp.Items)
}

func TestReportGroupBlobsInvalidHash(t *testing.T) {
	for _, bad := range []string{"nothexvalue", strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		w := serveListReportBlobs(authToken, bad)
		assert.Equalf(t, http.StatusBadRequest, w.Code, "hash %q must be rejected", bad)
	}
}

func serveUpdateReportGroup(token, groupHash, body string) *httptest.ResponseRecorder {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.PATCH("/reports/groups/:groupHash", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		h.UpdateReportGroup(c)
	})

	req, _ := http.NewRequest("PATCH", "/reports/groups/"+groupHash, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func serveDeleteReportGroup(token, groupHash string) *httptest.ResponseRecorder {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/reports/groups/:groupHash", utils.CheckPermission(utils.PermissionDelete, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		h.DeleteReportGroup(c)
	})

	req, _ := http.NewRequest("DELETE", "/reports/groups/"+groupHash, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestReportGroupResolveAndStatusFilter(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "resolve_and_filter"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-resolve", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)).Code)

	// New group defaults to open.
	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, model.ReportGroupStatusOpen, g.Status)

	w := serveUpdateReportGroup(authToken, hash, `{"status":"resolved"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	g = getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, model.ReportGroupStatusResolved, g.Status)
	require.NotNil(t, g.ResolvedAt, "resolvedAt must be set")
	assert.NotEmpty(t, g.ResolvedBy, "resolvedBy must be set")

	// status=open excludes the resolved group; resolved/all include it.
	countFor := func(status string) int64 {
		q := "reason=" + reason
		if status != "" {
			q += "&status=" + status
		}
		res := serveListReportGroups(authToken, q)
		require.Equal(t, http.StatusOK, res.Code, res.Body.String())
		var p model.PaginatedReportGroups
		require.NoError(t, json.Unmarshal(res.Body.Bytes(), &p))
		return p.Total
	}
	assert.Equal(t, int64(0), countFor("open"), "resolved group must be hidden from status=open")
	assert.Equal(t, int64(1), countFor("resolved"))
	assert.Equal(t, int64(1), countFor("all"))
	assert.Equal(t, int64(1), countFor(""), "no status filter returns all")
}

func TestReportGroupAutoReopenOnRegression(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "regression_reopen"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-regress-1", body).Code)
	require.Equal(t, http.StatusOK, serveUpdateReportGroup(authToken, hash, `{"status":"resolved"}`).Code)

	// A new event on a resolved group reopens it and clears the resolution markers.
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-regress-2", body).Code)

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, model.ReportGroupStatusOpen, g.Status, "resolved group must reopen on a new event")
	assert.Nil(t, g.ResolvedAt, "resolvedAt must be cleared on reopen")
	assert.Empty(t, g.ResolvedBy, "resolvedBy must be cleared on reopen")
	assert.Equal(t, int64(2), g.Stats.Count, "the regression event is still counted")
}

func TestReportGroupMutedStaysMuted(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "muted_noise"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-mute-1", body).Code)
	require.Equal(t, http.StatusOK, serveUpdateReportGroup(authToken, hash, `{"status":"muted"}`).Code)

	// New events keep counting but must not resurrect a muted group.
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-mute-2", body).Code)

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, model.ReportGroupStatusMuted, g.Status, "muted group must stay muted on a new event")
	assert.Equal(t, int64(2), g.Stats.Count)
}

func TestReportGroupUpdateValidation(t *testing.T) {
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "update_validation"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-updateval", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)).Code)

	t.Run("invalid status", func(t *testing.T) {
		w := serveUpdateReportGroup(authToken, hash, `{"status":"closed"}`)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
	t.Run("empty status", func(t *testing.T) {
		w := serveUpdateReportGroup(authToken, hash, `{}`)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
	t.Run("invalid hash", func(t *testing.T) {
		w := serveUpdateReportGroup(authToken, "nothex", `{"status":"resolved"}`)
		assert.Equal(t, http.StatusBadRequest, w.Code)
	})
	t.Run("unknown hash", func(t *testing.T) {
		w := serveUpdateReportGroup(authToken, strings.Repeat("f", 64), `{"status":"resolved"}`)
		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

func TestReportGroupTagsAndNote(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "tags_and_note"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-tagnote", reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)).Code)

	t.Run("set without status", func(t *testing.T) {
		w := serveUpdateReportGroup(authToken, hash, `{"tags":["ui","needs-repro"],"note":"tracked in JIRA-123"}`)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		g := getReportGroupDoc(t, idTestappApp, hash)
		require.NotNil(t, g)
		assert.Equal(t, []string{"ui", "needs-repro"}, g.Tags)
		assert.Equal(t, "tracked in JIRA-123", g.Note)
		assert.Equal(t, model.ReportGroupStatusOpen, g.Status, "metadata edit must not change status")
	})

	t.Run("clear tags and note", func(t *testing.T) {
		w := serveUpdateReportGroup(authToken, hash, `{"tags":[],"note":""}`)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		g := getReportGroupDoc(t, idTestappApp, hash)
		require.NotNil(t, g)
		assert.Empty(t, g.Tags)
		assert.Empty(t, g.Note)
	})

	t.Run("invalid tag", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, serveUpdateReportGroup(authToken, hash, `{"tags":["bad tag"]}`).Code)
	})
	t.Run("too many tags", func(t *testing.T) {
		tags := make([]string, 21)
		for i := range tags {
			tags[i] = fmt.Sprintf("t%d", i)
		}
		b, _ := json.Marshal(map[string][]string{"tags": tags})
		assert.Equal(t, http.StatusBadRequest, serveUpdateReportGroup(authToken, hash, string(b)).Code)
	})
	t.Run("note too long", func(t *testing.T) {
		b, _ := json.Marshal(map[string]string{"note": strings.Repeat("a", 2001)})
		assert.Equal(t, http.StatusBadRequest, serveUpdateReportGroup(authToken, hash, string(b)).Code)
	})
}

func TestReportGroupTagsNotePersistOnReopen(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "tags_persist_reopen"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	body := reportBody(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-tagpersist-1", body).Code)
	require.Equal(t, http.StatusOK, serveUpdateReportGroup(authToken, hash, `{"status":"resolved","tags":["flaky"],"note":"third-party"}`).Code)

	// A regression reopens the group but must preserve triage metadata.
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-tagpersist-2", body).Code)

	g := getReportGroupDoc(t, idTestappApp, hash)
	require.NotNil(t, g)
	assert.Equal(t, model.ReportGroupStatusOpen, g.Status)
	assert.Nil(t, g.ResolvedAt, "resolution markers cleared on reopen")
	assert.Equal(t, []string{"flaky"}, g.Tags, "tags survive reopen")
	assert.Equal(t, "third-party", g.Note, "note survives reopen")
}

func TestReportGroupUpdateCrossOwnerDenied(t *testing.T) {
	flushReportRateLimits(t)
	appID := createReportEnabledApp(t, authTokenSecondUser, "owner2update")
	key := reportKeyForApp(t, appID)
	reason := "cross_owner_update"
	hash := computeReportGroupHash("owner2update", rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-crossupd", reportBody("owner2update", rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)).Code)

	// Admin (a different owner) must not be able to change another owner's group.
	w := serveUpdateReportGroup(authToken, hash, `{"status":"resolved"}`)
	assert.Equal(t, http.StatusNotFound, w.Code)

	g := getReportGroupDoc(t, appID, hash)
	require.NotNil(t, g)
	assert.Equal(t, model.ReportGroupStatusOpen, g.Status, "group must be untouched by a non-owner")
}

func TestReportGroupUpdateTeamUserScoping(t *testing.T) {
	flushReportRateLimits(t)

	// Allowed app (testapp is in the team user's allowed_apps).
	allowedKey := reportKeyForApp(t, idTestappApp)
	allowedName := reportAppName(t, idTestappApp)
	allowedReason := "team_update_allowed"
	allowedHash := computeReportGroupHash(allowedName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, allowedReason)
	require.Equal(t, http.StatusAccepted, ingestWithKey(allowedKey, "dev-teamupd-a", reportBody(allowedName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, allowedReason)).Code)

	// Denied app (public testapp is NOT in allowed_apps).
	deniedKey := reportKeyForApp(t, idPublicTestappApp)
	deniedName := reportAppName(t, idPublicTestappApp)
	deniedReason := "team_update_denied"
	deniedHash := computeReportGroupHash(deniedName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, deniedReason)
	require.Equal(t, http.StatusAccepted, ingestWithKey(deniedKey, "dev-teamupd-d", reportBody(deniedName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, deniedReason)).Code)

	wAllowed := serveUpdateReportGroup(teamUserToken, allowedHash, `{"status":"resolved"}`)
	assert.Equal(t, http.StatusOK, wAllowed.Code, "team user may update a group of an allowed app")

	wDenied := serveUpdateReportGroup(teamUserToken, deniedHash, `{"status":"resolved"}`)
	assert.Equal(t, http.StatusNotFound, wDenied.Code, "team user must not update a group of a non-allowed app")

	g := getReportGroupDoc(t, idPublicTestappApp, deniedHash)
	require.NotNil(t, g)
	assert.Equal(t, model.ReportGroupStatusOpen, g.Status)
}

func TestReportGroupDelete(t *testing.T) {
	flushReportRateLimits(t)
	key := reportKeyForApp(t, idTestappApp)
	name := reportAppName(t, idTestappApp)
	reason := "delete_group"
	hash := computeReportGroupHash(name, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	payload := gzipBase64(t, []byte(`{"trace":"boom"}`))
	body := reportBodyWithDetails(name, reason, "gzip+base64", "application/json", payload)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-delete", body).Code)
	require.NotNil(t, getReportGroupDoc(t, idTestappApp, hash))
	require.Equal(t, int64(1), countReportBlobDocs(t, idTestappApp, hash))

	w := serveDeleteReportGroup(authToken, hash)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Nil(t, getReportGroupDoc(t, idTestappApp, hash), "group doc must be removed")
	assert.Equal(t, int64(0), countReportBlobDocs(t, idTestappApp, hash), "blob metadata must be removed")

	// Deleting again is a no-op -> 404.
	assert.Equal(t, http.StatusNotFound, serveDeleteReportGroup(authToken, hash).Code)
}

func TestReportGroupDeleteValidationAndScoping(t *testing.T) {
	flushReportRateLimits(t)

	t.Run("invalid hash", func(t *testing.T) {
		assert.Equal(t, http.StatusBadRequest, serveDeleteReportGroup(authToken, "nothex").Code)
	})
	t.Run("unknown hash", func(t *testing.T) {
		assert.Equal(t, http.StatusNotFound, serveDeleteReportGroup(authToken, strings.Repeat("f", 64)).Code)
	})
	t.Run("cross owner denied", func(t *testing.T) {
		appID := createReportEnabledApp(t, authTokenSecondUser, "owner2delete")
		key := reportKeyForApp(t, appID)
		reason := "cross_owner_delete"
		hash := computeReportGroupHash("owner2delete", rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
		require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-crossdel", reportBody("owner2delete", rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)).Code)

		assert.Equal(t, http.StatusNotFound, serveDeleteReportGroup(authToken, hash).Code)
		assert.NotNil(t, getReportGroupDoc(t, appID, hash), "a non-owner delete must not remove the group")
	})
}

// App deletion does not cascade into report data, so the groups the ingest tests
// produced have to be removed through the delete API while their app still exists -
// that is also what erases their blobs from storage.
func TestReportGroupsCleanup(t *testing.T) {
	listGroups := func() model.PaginatedReportGroups {
		res := serveListReportGroups(authToken, "status=all&limit=500")
		require.Equal(t, http.StatusOK, res.Code, res.Body.String())
		var page model.PaginatedReportGroups
		require.NoError(t, json.Unmarshal(res.Body.Bytes(), &page))
		return page
	}

	page := listGroups()
	require.Equal(t, page.Total, int64(len(page.Items)), "every group must fit on one page")

	for _, group := range page.Items {
		w := serveDeleteReportGroup(authToken, group.GroupHash)
		require.Equal(t, http.StatusOK, w.Code, "delete group %s: %s", group.GroupHash, w.Body.String())
	}

	assert.Equal(t, int64(0), listGroups().Total)

	for _, appIDHex := range []string{idTestappApp, idPublicTestappApp} {
		oid, err := primitive.ObjectIDFromHex(appIDHex)
		require.NoError(t, err)
		blobs, err := mongoDatabase.Collection("report_blobs").CountDocuments(context.TODO(), bson.M{"app_id": oid})
		require.NoError(t, err)
		assert.Equal(t, int64(0), blobs, "blob metadata of %s must go with its groups", appIDHex)
	}
}

// ---------------------------------------------------------------------------
// Webhooks. The dispatcher started in setup() sends to httptest receivers on
// loopback, so most tests allow private networks for their own duration.
// ---------------------------------------------------------------------------

const webhookWait = 15 * time.Second

type webhookRequest struct {
	method string
	path   string
	query  url.Values
	header http.Header
	body   []byte
}

type webhookReceiver struct {
	*httptest.Server
	requests chan webhookRequest
}

func newWebhookReceiver(t *testing.T, status int) *webhookReceiver {
	t.Helper()
	r := &webhookReceiver{requests: make(chan webhookRequest, 32)}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.requests <- webhookRequest{method: req.Method, path: req.URL.Path, query: req.URL.Query(), header: req.Header.Clone(), body: body}
		w.WriteHeader(status)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *webhookReceiver) next(t *testing.T) webhookRequest {
	t.Helper()
	select {
	case req := <-r.requests:
		return req
	case <-time.After(webhookWait):
		t.Fatal("the webhook receiver got no request")
		return webhookRequest{}
	}
}

func (r *webhookReceiver) expectNone(t *testing.T, wait time.Duration) {
	t.Helper()
	select {
	case req := <-r.requests:
		t.Fatalf("unexpected webhook request %s: %s", req.header.Get("X-FaynoSync-Event"), req.body)
	case <-time.After(wait):
	}
}

func allowWebhookPrivateNetworks(t *testing.T, allow bool) {
	t.Helper()
	prev := viper.GetBool("WEBHOOKS_ALLOW_PRIVATE_NETWORKS")
	viper.Set("WEBHOOKS_ALLOW_PRIVATE_NETWORKS", allow)
	t.Cleanup(func() { viper.Set("WEBHOOKS_ALLOW_PRIVATE_NETWORKS", prev) })
}

func purgeAppWebhooks(appIDHex string) {
	oid, err := primitive.ObjectIDFromHex(appIDHex)
	if err != nil {
		return
	}
	mongoDatabase.Collection("webhooks").DeleteMany(context.TODO(), bson.M{"app_id": oid})
	mongoDatabase.Collection("webhook_deliveries").DeleteMany(context.TODO(), bson.M{"app_id": oid})
}

func webhookRouter() *gin.Engine {
	router := gin.New()
	h := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	authorized := router.Group("/", utils.AuthMiddleware(mongoDatabase))
	access := utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase)
	authorized.GET("/webhooks", access, h.ListWebhooks)
	authorized.POST("/webhooks", access, h.CreateWebhook)
	authorized.PATCH("/webhooks/:id", access, h.UpdateWebhook)
	authorized.DELETE("/webhooks/:id", access, h.DeleteWebhook)
	authorized.POST("/webhooks/:id/secret", access, h.RotateWebhookSecret)
	authorized.POST("/webhooks/:id/test", access, h.TestWebhook)
	authorized.GET("/webhooks/:id/deliveries", access, h.ListWebhookDeliveries)
	authorized.POST("/apps/update", access, h.UpdateSpecificApp)
	authorized.DELETE("/app/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceApps, mongoDatabase), h.DeleteApp)
	adminOnly := utils.AdminOnlyMiddleware(mongoDatabase)
	authorized.GET("/settings/slack", adminOnly, h.GetSlackSettings)
	authorized.PUT("/settings/slack", adminOnly, h.PutSlackSettings)
	authorized.DELETE("/settings/slack", adminOnly, h.DeleteSlackSettings)
	return router
}

func serveWebhookAPI(t *testing.T, token, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequest(method, path, reader)
	require.NoError(t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	webhookRouter().ServeHTTP(w, req)
	return w
}

func webhookCreateBody(t *testing.T, appID, name, url, format string, events ...string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"app_id": appID, "name": name, "url": url, "format": format, "events": events})
	require.NoError(t, err)
	return string(body)
}

func createWebhook(t *testing.T, token, appID, name, url, format string, events ...string) (webhooks.WebhookView, string) {
	t.Helper()
	w := serveWebhookAPI(t, token, "POST", "/webhooks", webhookCreateBody(t, appID, name, url, format, events...))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var resp struct {
		Webhook webhooks.WebhookView `json:"webhook"`
		Secret  string               `json:"secret"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return resp.Webhook, resp.Secret
}

func listWebhooks(t *testing.T, token, appID string) []webhooks.WebhookView {
	t.Helper()
	w := serveWebhookAPI(t, token, "GET", "/webhooks?app_id="+appID, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Webhooks []webhooks.WebhookView `json:"webhooks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return resp.Webhooks
}

type webhookDeliveryPage struct {
	Items []webhooks.DeliveryView `json:"items"`
	Total int64                   `json:"total"`
}

func listWebhookDeliveries(t *testing.T, token, webhookID string) webhookDeliveryPage {
	t.Helper()
	w := serveWebhookAPI(t, token, "GET", "/webhooks/"+webhookID+"/deliveries", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page webhookDeliveryPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	return page
}

func webhookDeliveries(t *testing.T, webhookID string) []webhooks.Delivery {
	t.Helper()
	deliveries, err := findWebhookDeliveries(webhookID)
	require.NoError(t, err)
	return deliveries
}

func findWebhookDeliveries(webhookID string) ([]webhooks.Delivery, error) {
	oid, err := primitive.ObjectIDFromHex(webhookID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cursor, err := mongoDatabase.Collection("webhook_deliveries").Find(ctx, bson.M{"webhook_id": oid})
	if err != nil {
		return nil, err
	}
	var deliveries []webhooks.Delivery
	err = cursor.All(ctx, &deliveries)
	return deliveries, err
}

// The condition runs on another goroutine, where a failed require could not stop the test:
// a query error only means another poll.
func waitForWebhookDelivery(t *testing.T, webhookID string, match func(webhooks.Delivery) bool) webhooks.Delivery {
	t.Helper()
	var found webhooks.Delivery
	require.Eventually(t, func() bool {
		deliveries, err := findWebhookDeliveries(webhookID)
		if err != nil {
			return false
		}
		for _, delivery := range deliveries {
			if match(delivery) {
				found = delivery
				return true
			}
		}
		return false
	}, webhookWait, 100*time.Millisecond)
	return found
}

type webhookEnvelope struct {
	PayloadVersion int             `json:"payload_version"`
	DeliveryID     string          `json:"delivery_id"`
	Event          string          `json:"event"`
	OccurredAt     time.Time       `json:"occurred_at"`
	App            webhooks.AppRef `json:"app"`
	Actor          *string         `json:"actor"`
	Data           json.RawMessage `json:"data"`
}

func decodeWebhookEnvelope(t *testing.T, body []byte, data any) webhookEnvelope {
	t.Helper()
	var envelope webhookEnvelope
	require.NoError(t, json.Unmarshal(body, &envelope), string(body))
	if data != nil {
		require.NoError(t, json.Unmarshal(envelope.Data, data), string(envelope.Data))
	}
	return envelope
}

// Computed here rather than with webhooks.Sign, so the test checks the documented scheme.
func assertWebhookSignature(t *testing.T, req webhookRequest, secret string) {
	t.Helper()
	timestamp := req.header.Get("X-FaynoSync-Timestamp")
	require.NotEmpty(t, timestamp)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "." + string(req.body)))
	assert.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), req.header.Get("X-FaynoSync-Signature"))
}

func setVersionPublished(t *testing.T, versionID, appName, version string, publish bool) {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	dataPart, err := writer.CreateFormField("data")
	require.NoError(t, err)
	payload := fmt.Sprintf(`{"id": "%s", "app_name": "%s", "version": "%s", "channel": "stable", "publish": %t, "critical": false, "platform": "universalPlatform", "arch": "universalArch"}`, versionID, appName, version, publish)
	_, err = dataPart.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	req, err := http.NewRequest("POST", "/apps/update", body)
	require.NoError(t, err)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+authToken)
	w := httptest.NewRecorder()
	webhookRouter().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestWebhooksVersionLifecycle(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	const appName = "webhookapp"
	appID := createReportEnabledApp(t, authToken, appName)
	t.Cleanup(func() { purgeAppWebhooks(appID) })

	generic := newWebhookReceiver(t, http.StatusOK)
	discord := newWebhookReceiver(t, http.StatusNoContent)

	hook, secret := createWebhook(t, authToken, appID, "ci", generic.URL+"/hooks/faynosync", "generic",
		"version.deleted", "version.published", "version.unpublished", "version.published")
	require.True(t, strings.HasPrefix(secret, "whsec_"), secret)
	assert.Equal(t, secret[:14], hook.SecretPrefix)
	assert.Equal(t, []string{"version.published", "version.unpublished", "version.deleted"}, hook.Events, "events are deduplicated in canonical order")
	assert.Equal(t, generic.URL+"/hooks/faynosync", hook.URL, "generic URLs are shown in full")
	assert.True(t, hook.Enabled)
	assert.Equal(t, "admin", hook.CreatedBy)
	assert.Equal(t, appID, hook.AppID)

	chat, chatSecret := createWebhook(t, authToken, appID, "releases", discord.URL+"/api/webhooks/123/token-value", "discord", "version.published")
	assert.Empty(t, chatSecret, "only generic webhooks have a secret")
	assert.Empty(t, chat.SecretPrefix)
	assert.Equal(t, discord.URL+"/api/webhooks/123/***", chat.URL, "the token part of chat webhook URLs is masked")

	t.Run("list never returns secrets or chat tokens", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "GET", "/webhooks?app_id="+appID, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.NotContains(t, w.Body.String(), secret)
		assert.NotContains(t, w.Body.String(), "token-value")
		assert.Len(t, listWebhooks(t, authToken, appID), 2)
	})

	t.Run("validation", func(t *testing.T) {
		cases := map[string]string{
			"invalid app id":   webhookCreateBody(t, "not-an-id", "n", "https://example.com/h", "generic", "version.published"),
			"unknown format":   webhookCreateBody(t, appID, "n", "https://example.com/h", "teams", "version.published"),
			"unknown event":    webhookCreateBody(t, appID, "n", "https://example.com/h", "generic", "version.created"),
			"ping event":       webhookCreateBody(t, appID, "n", "https://example.com/h", "generic", "ping"),
			"no events":        webhookCreateBody(t, appID, "n", "https://example.com/h", "generic"),
			"blank name":       webhookCreateBody(t, appID, "  ", "https://example.com/h", "generic", "version.published"),
			"ftp url":          webhookCreateBody(t, appID, "n", "ftp://example.com/h", "generic", "version.published"),
			"credentials":      webhookCreateBody(t, appID, "n", "https://user:pass@example.com/h", "generic", "version.published"),
			"link-local":       webhookCreateBody(t, appID, "n", "http://169.254.169.254/latest/meta-data", "generic", "version.published"),
			"ipv4-mapped link": webhookCreateBody(t, appID, "n", "http://[::ffff:169.254.169.254]/", "generic", "version.published"),
		}
		for name, body := range cases {
			t.Run(name, func(t *testing.T) {
				w := serveWebhookAPI(t, authToken, "POST", "/webhooks", body)
				assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			})
		}
		assert.Len(t, listWebhooks(t, authToken, appID), 2, "rejected webhooks are not stored")
	})

	t.Run("another tenant cannot see or touch them", func(t *testing.T) {
		w := serveWebhookAPI(t, authTokenSecondUser, "GET", "/webhooks?app_id="+appID, "")
		assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		w = serveWebhookAPI(t, authTokenSecondUser, "POST", "/webhooks", webhookCreateBody(t, appID, "n", "https://example.com/h", "generic", "version.published"))
		assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())

		requests := []struct{ method, path, body string }{
			{"PATCH", "/webhooks/" + hook.ID, `{"enabled": false}`},
			{"DELETE", "/webhooks/" + hook.ID, ""},
			{"POST", "/webhooks/" + hook.ID + "/secret", ""},
			{"POST", "/webhooks/" + hook.ID + "/test", ""},
			{"GET", "/webhooks/" + hook.ID + "/deliveries", ""},
		}
		for _, r := range requests {
			w := serveWebhookAPI(t, authTokenSecondUser, r.method, r.path, r.body)
			assert.Equal(t, http.StatusNotFound, w.Code, "%s %s: %s", r.method, r.path, w.Body.String())
			assert.JSONEq(t, `{"error":"webhook not found"}`, w.Body.String())
		}
		generic.expectNone(t, 200*time.Millisecond)
	})

	versionID := uploadVersionToChannelAsAdminPublished(t, appName, "1.0.0", "stable", true)

	t.Run("upload of a published version", func(t *testing.T) {
		published := generic.next(t)
		assert.Equal(t, "/hooks/faynosync", published.path)
		assert.Equal(t, "application/json", published.header.Get("Content-Type"))
		assert.Equal(t, "version.published", published.header.Get("X-FaynoSync-Event"))
		assertWebhookSignature(t, published, secret)

		var data webhooks.VersionData
		envelope := decodeWebhookEnvelope(t, published.body, &data)
		assert.Equal(t, 1, envelope.PayloadVersion)
		assert.Equal(t, published.header.Get("X-FaynoSync-Delivery"), envelope.DeliveryID)
		assert.Equal(t, "version.published", envelope.Event)
		assert.Equal(t, webhooks.AppRef{ID: appID, Name: appName}, envelope.App)
		require.NotNil(t, envelope.Actor)
		assert.Equal(t, "admin", *envelope.Actor)
		assert.Equal(t, versionID, data.Version.ID)
		assert.Equal(t, "1.0.0", data.Version.Version)
		assert.Equal(t, "stable", data.Version.Channel)
		assert.True(t, data.Version.Published)
		assert.Equal(t, 100, data.Version.RolloutPercent)
		require.Len(t, data.Version.Artifacts, 1)
		assert.Equal(t, "universalPlatform", data.Version.Artifacts[0].Platform)
		assert.Equal(t, "universalArch", data.Version.Artifacts[0].Arch)
		assert.NotEmpty(t, data.Version.Artifacts[0].Link)

		message := discord.next(t)
		assert.Equal(t, "/api/webhooks/123/token-value", message.path)
		assert.Empty(t, message.header.Get("X-FaynoSync-Signature"))
		var discordBody struct {
			AllowedMentions struct {
				Parse []string `json:"parse"`
			} `json:"allowed_mentions"`
			Embeds []struct {
				Title string `json:"title"`
			} `json:"embeds"`
		}
		require.NoError(t, json.Unmarshal(message.body, &discordBody), string(message.body))
		assert.NotNil(t, discordBody.AllowedMentions.Parse)
		assert.Empty(t, discordBody.AllowedMentions.Parse, "mentions are never parsed")
		require.Len(t, discordBody.Embeds, 1)
		assert.Equal(t, appName+" 1.0.0 (stable)", discordBody.Embeds[0].Title, "Discord gets the version card")

		waitForWebhookDelivery(t, hook.ID, func(d webhooks.Delivery) bool { return d.Status == webhooks.StatusSucceeded })
		page := listWebhookDeliveries(t, authToken, hook.ID)
		require.Equal(t, int64(1), page.Total)
		item := page.Items[0]
		assert.Equal(t, envelope.DeliveryID, item.ID)
		assert.Equal(t, "version.published", item.Event)
		assert.Equal(t, webhooks.StatusSucceeded, item.Status)
		assert.Equal(t, 1, item.Attempts)
		assert.Nil(t, item.NextAttemptAt)
		assert.NotNil(t, item.FinishedAt)
		require.Len(t, item.AttemptLog, 1)
		assert.Equal(t, http.StatusOK, item.AttemptLog[0].StatusCode)
		assert.JSONEq(t, string(published.body), string(item.Payload))

		require.Eventually(t, func() bool {
			for _, h := range listWebhooks(t, authToken, appID) {
				if h.ID == chat.ID {
					return h.LastDelivery != nil && h.LastDelivery.Status == webhooks.StatusSucceeded && h.LastDelivery.StatusCode == http.StatusNoContent
				}
			}
			return false
		}, webhookWait, 100*time.Millisecond, "last_delivery of the discord webhook")
	})

	t.Run("unpublish emits once", func(t *testing.T) {
		setVersionPublished(t, versionID, appName, "1.0.0", false)
		unpublished := generic.next(t)
		assert.Equal(t, "version.unpublished", unpublished.header.Get("X-FaynoSync-Event"))
		assertWebhookSignature(t, unpublished, secret)
		var data webhooks.VersionData
		decodeWebhookEnvelope(t, unpublished.body, &data)
		assert.Equal(t, versionID, data.Version.ID)
		assert.False(t, data.Version.Published)

		// Already unpublished: no transition, no event.
		setVersionPublished(t, versionID, appName, "1.0.0", false)
		generic.expectNone(t, time.Second)
	})

	t.Run("delete", func(t *testing.T) {
		w := serveDeleteVersion(t, authToken, versionID)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		deleted := generic.next(t)
		assert.Equal(t, "version.deleted", deleted.header.Get("X-FaynoSync-Event"))
		var data webhooks.VersionData
		envelope := decodeWebhookEnvelope(t, deleted.body, &data)
		require.NotNil(t, envelope.Actor)
		assert.Equal(t, "admin", *envelope.Actor)
		assert.Equal(t, "1.0.0", data.Version.Version)
		assert.Equal(t, "stable", data.Version.Channel)

		require.Eventually(t, func() bool {
			return listWebhookDeliveries(t, authToken, hook.ID).Total == 3
		}, webhookWait, 100*time.Millisecond)
		assert.Equal(t, int64(1), listWebhookDeliveries(t, authToken, chat.ID).Total, "the discord webhook only wants version.published")
		discord.expectNone(t, 200*time.Millisecond)
	})

	t.Run("update", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+chat.ID, `{"enabled": false, "name": "releases (paused)", "format": "discord"}`)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var resp struct {
			Webhook webhooks.WebhookView `json:"webhook"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.False(t, resp.Webhook.Enabled)
		assert.Equal(t, "releases (paused)", resp.Webhook.Name)
		assert.Equal(t, chat.URL, resp.Webhook.URL)

		invalid := map[string]string{
			`{"format": "slack"}`:                "format cannot be changed; create a new webhook instead",
			`{}`:                                 "nothing to update",
			`{"events": []}`:                     "",
			`{"name": ""}`:                       "",
			`{"url": "http://169.254.169.254/"}`: "",
		}
		for body, message := range invalid {
			w := serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+chat.ID, body)
			assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", body, w.Body.String())
			if message != "" {
				assert.JSONEq(t, fmt.Sprintf(`{"error":%q}`, message), w.Body.String())
			}
		}

		w = serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+primitive.NewObjectID().Hex(), `{"enabled": true}`)
		assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		w = serveWebhookAPI(t, authToken, "PATCH", "/webhooks/not-an-id", `{"enabled": true}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	})

	t.Run("rotate secret", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "POST", "/webhooks/"+hook.ID+"/secret", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var resp struct {
			Webhook webhooks.WebhookView `json:"webhook"`
			Secret  string               `json:"secret"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.True(t, strings.HasPrefix(resp.Secret, "whsec_"))
		assert.NotEqual(t, secret, resp.Secret)
		assert.Equal(t, resp.Secret[:14], resp.Webhook.SecretPrefix)
		secret = resp.Secret

		w = serveWebhookAPI(t, authToken, "POST", "/webhooks/"+chat.ID+"/secret", "")
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	})

	t.Run("send test", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "POST", "/webhooks/"+hook.ID+"/test", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var resp struct {
			Delivery webhooks.DeliveryView `json:"delivery"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.Equal(t, "ping", resp.Delivery.Event)
		assert.Equal(t, webhooks.StatusSucceeded, resp.Delivery.Status)
		assert.Equal(t, 1, resp.Delivery.Attempts)
		require.Len(t, resp.Delivery.AttemptLog, 1)
		assert.Equal(t, http.StatusOK, resp.Delivery.AttemptLog[0].StatusCode)

		ping := generic.next(t)
		assert.Equal(t, "ping", ping.header.Get("X-FaynoSync-Event"))
		assertWebhookSignature(t, ping, secret)
		envelope := decodeWebhookEnvelope(t, ping.body, nil)
		assert.Equal(t, resp.Delivery.ID, envelope.DeliveryID)
		assert.Equal(t, appName, envelope.App.Name)

		assert.Equal(t, int64(4), listWebhookDeliveries(t, authToken, hook.ID).Total, "test deliveries are logged too")
	})

	t.Run("delivery log filters and paging", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "GET", "/webhooks/"+hook.ID+"/deliveries?status=failed", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var page webhookDeliveryPage
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
		assert.Equal(t, int64(0), page.Total)

		w = serveWebhookAPI(t, authToken, "GET", "/webhooks/"+hook.ID+"/deliveries?limit=1&page=2", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
		assert.Equal(t, int64(4), page.Total)
		require.Len(t, page.Items, 1)
		assert.Equal(t, "version.deleted", page.Items[0].Event, "newest first")

		for _, query := range []string{"status=retrying", "page=0", "limit=abc"} {
			w := serveWebhookAPI(t, authToken, "GET", "/webhooks/"+hook.ID+"/deliveries?"+query, "")
			assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", query, w.Body.String())
		}
	})

	t.Run("delete removes the delivery log", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "DELETE", "/webhooks/"+hook.ID, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.JSONEq(t, `{"deleted":true}`, w.Body.String())

		w = serveWebhookAPI(t, authToken, "GET", "/webhooks/"+hook.ID+"/deliveries", "")
		assert.Equal(t, http.StatusNotFound, w.Code, w.Body.String())
		assert.Empty(t, webhookDeliveries(t, hook.ID))
		assert.Len(t, listWebhooks(t, authToken, appID), 1)
	})
}

func TestWebhooksLimitPerApp(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	appID := createReportEnabledApp(t, authToken, "webhooklimitapp")
	t.Cleanup(func() { purgeAppWebhooks(appID) })

	for i := 0; i < webhooks.MaxWebhooksPerApp; i++ {
		createWebhook(t, authToken, appID, fmt.Sprintf("hook %d", i), "https://example.com/h", "slack", "version.published")
	}
	w := serveWebhookAPI(t, authToken, "POST", "/webhooks", webhookCreateBody(t, appID, "one too many", "https://example.com/h", "slack", "version.published"))
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Len(t, listWebhooks(t, authToken, appID), webhooks.MaxWebhooksPerApp)
}

// The team user has apps.edit with testapp and teamapp in the allowed list at this point.
func TestWebhooksTeamUserAccess(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	receiver := newWebhookReceiver(t, http.StatusOK)

	hook, _ := createWebhook(t, teamUserToken, idTeamApp, "team alerts", receiver.URL+"/services/T000/B000/XXXX", "slack", "report_group.created")
	t.Cleanup(func() { serveWebhookAPI(t, authToken, "DELETE", "/webhooks/"+hook.ID, "") })
	assert.Equal(t, "teamuser1", hook.CreatedBy)
	assert.Equal(t, receiver.URL+"/services/T000/B000/***", hook.URL)

	oid, err := primitive.ObjectIDFromHex(hook.ID)
	require.NoError(t, err)
	var stored webhooks.Webhook
	require.NoError(t, mongoDatabase.Collection("webhooks").FindOne(context.TODO(), bson.M{"_id": oid}).Decode(&stored))
	assert.Equal(t, "admin", stored.Owner, "a team user's webhook belongs to their admin")

	found := false
	for _, h := range listWebhooks(t, authToken, idTeamApp) {
		found = found || h.ID == hook.ID
	}
	assert.True(t, found, "the admin sees the team user's webhook")

	w := serveWebhookAPI(t, teamUserToken, "POST", "/webhooks/"+hook.ID+"/test", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	message := receiver.next(t)
	var slackBody struct {
		Text   string           `json:"text"`
		Blocks []map[string]any `json:"blocks"`
	}
	require.NoError(t, json.Unmarshal(message.body, &slackBody), string(message.body))
	assert.Equal(t, "teamapp: test delivery", slackBody.Text)
	assert.NotEmpty(t, slackBody.Blocks)

	t.Run("app outside the allowed list", func(t *testing.T) {
		w := serveWebhookAPI(t, teamUserToken, "POST", "/webhooks", webhookCreateBody(t, idPublicTestappApp, "n", "https://example.com/h", "generic", "version.published"))
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		w = serveWebhookAPI(t, teamUserToken, "GET", "/webhooks?app_id="+idPublicTestappApp, "")
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

		adminHook, _ := createWebhook(t, authToken, idPublicTestappApp, "admin only", "https://example.com/h", "generic", "version.published")
		t.Cleanup(func() { serveWebhookAPI(t, authToken, "DELETE", "/webhooks/"+adminHook.ID, "") })
		for _, r := range []struct{ method, path, body string }{
			{"PATCH", "/webhooks/" + adminHook.ID, `{"enabled": false}`},
			{"DELETE", "/webhooks/" + adminHook.ID, ""},
			{"POST", "/webhooks/" + adminHook.ID + "/secret", ""},
			{"GET", "/webhooks/" + adminHook.ID + "/deliveries", ""},
		} {
			w := serveWebhookAPI(t, teamUserToken, r.method, r.path, r.body)
			assert.Equal(t, http.StatusForbidden, w.Code, "%s %s: %s", r.method, r.path, w.Body.String())
		}
	})
}

// To verify: store Webhook.URL/Secret or SlackSettings.BotToken with their bson tags; the
// raw documents hold them in plain text.
func TestWebhooksSecretsSealedAtRest(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	receiver := newWebhookReceiver(t, http.StatusOK)
	url := receiver.URL + "/hooks/sealed"

	hook, secret := createWebhook(t, authToken, idTeamApp, "sealed", url, "generic", "report_group.created")
	t.Cleanup(func() { serveWebhookAPI(t, authToken, "DELETE", "/webhooks/"+hook.ID, "") })
	oid, err := primitive.ObjectIDFromHex(hook.ID)
	require.NoError(t, err)
	raw := func() bson.M {
		var doc bson.M
		require.NoError(t, mongoDatabase.Collection("webhooks").FindOne(context.TODO(), bson.M{"_id": oid}).Decode(&doc))
		return doc
	}
	assertSealed := func(doc bson.M, field, plain string) {
		value, _ := doc[field].(string)
		assert.True(t, strings.HasPrefix(value, "v1:"), "%s is stored sealed: %q", field, value)
		assert.NotContains(t, value, plain)
	}

	doc := raw()
	assertSealed(doc, "url", "hooks/sealed")
	assertSealed(doc, "secret", secret)
	stored, err := webhooks.GetWebhook(context.TODO(), mongoDatabase, oid)
	require.NoError(t, err)
	assert.Equal(t, url, stored.URL)
	assert.Equal(t, secret, stored.Secret)

	w := serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+hook.ID, `{"url": "`+receiver.URL+`/hooks/moved"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assertSealed(raw(), "url", "hooks/moved")
	stored, err = webhooks.GetWebhook(context.TODO(), mongoDatabase, oid)
	require.NoError(t, err)
	assert.Equal(t, receiver.URL+"/hooks/moved", stored.URL)

	w = serveWebhookAPI(t, authToken, "POST", "/webhooks/"+hook.ID+"/secret", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var rotated struct {
		Secret string `json:"secret"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rotated))
	assertSealed(raw(), "secret", rotated.Secret)

	t.Run("without the key nothing secret is saved", func(t *testing.T) {
		key := viper.GetString(webhooks.EnvSecretsKey)
		viper.Set(webhooks.EnvSecretsKey, "")
		t.Cleanup(func() { viper.Set(webhooks.EnvSecretsKey, key) })
		before := raw()

		requests := []struct{ method, path, body string }{
			{"POST", "/webhooks", webhookCreateBody(t, idTeamApp, "n", receiver.URL+"/h", "generic", "report_group.created")},
			{"PATCH", "/webhooks/" + hook.ID, `{"url": "` + receiver.URL + `/hooks/other"}`},
			{"POST", "/webhooks/" + hook.ID + "/secret", ""},
			{"PUT", "/settings/slack", `{"token": "xoxb-never-sent-to-slack"}`},
		}
		for _, r := range requests {
			w := serveWebhookAPI(t, authToken, r.method, r.path, r.body)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code, "%s %s: %s", r.method, r.path, w.Body.String())
			assert.Contains(t, w.Body.String(), "SECRETS_ENCRYPTION_KEY is not set")
		}
		after := raw()
		assert.Equal(t, before["url"], after["url"])
		assert.Equal(t, before["secret"], after["secret"])
		listed := listWebhooks(t, authToken, idTeamApp)
		require.Len(t, listed, 1, "the webhook stays listable")
		assert.Contains(t, listed[0].Problem, "SECRETS_ENCRYPTION_KEY is not set")

		w := serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+hook.ID, `{"name": "renamed"}`)
		assert.Equal(t, http.StatusOK, w.Code, "a change without secrets needs no key: %s", w.Body.String())
	})

	t.Run("under another key the owner is told what to re-enter", func(t *testing.T) {
		key := viper.GetString(webhooks.EnvSecretsKey)
		viper.Set(webhooks.EnvSecretsKey, "another-secrets-encryption-key-0123456789")
		t.Cleanup(func() { viper.Set(webhooks.EnvSecretsKey, key) })

		listed := listWebhooks(t, authToken, idTeamApp)
		require.Len(t, listed, 1)
		assert.Empty(t, listed[0].URL)
		assert.Contains(t, listed[0].Problem, "edit the webhook and enter the URL again")
	})
}

func TestWebhooksPrivateNetworksBlockedByDefault(t *testing.T) {
	allowWebhookPrivateNetworks(t, false)
	appID := createReportEnabledApp(t, authToken, "webhookssrfapp")
	t.Cleanup(func() { purgeAppWebhooks(appID) })
	receiver := newWebhookReceiver(t, http.StatusOK)

	for _, target := range []string{receiver.URL, "http://localhost:8080/h", "http://10.0.0.1/h", "http://[::1]/h", "http://[fd00::1]/h"} {
		w := serveWebhookAPI(t, authToken, "POST", "/webhooks", webhookCreateBody(t, appID, "n", target, "generic", "version.published"))
		assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", target, w.Body.String())
	}

	// A webhook saved while the option was on is refused at connect time once it is off.
	viper.Set("WEBHOOKS_ALLOW_PRIVATE_NETWORKS", true)
	hook, _ := createWebhook(t, authToken, appID, "local", receiver.URL, "generic", "version.published")
	viper.Set("WEBHOOKS_ALLOW_PRIVATE_NETWORKS", false)

	w := serveWebhookAPI(t, authToken, "POST", "/webhooks/"+hook.ID+"/test", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp struct {
		Delivery webhooks.DeliveryView `json:"delivery"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, webhooks.StatusFailed, resp.Delivery.Status)
	require.Len(t, resp.Delivery.AttemptLog, 1)
	assert.Zero(t, resp.Delivery.AttemptLog[0].StatusCode)
	assert.Contains(t, resp.Delivery.AttemptLog[0].Error, "destination address is not allowed")
	receiver.expectNone(t, 200*time.Millisecond)
}

func TestWebhooksRetryAfterServerError(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	const appName = "webhookretryapp"
	appID := createReportEnabledApp(t, authToken, appName)
	t.Cleanup(func() { purgeAppWebhooks(appID) })
	receiver := newWebhookReceiver(t, http.StatusServiceUnavailable)

	hook, _ := createWebhook(t, authToken, appID, "flaky", receiver.URL, "generic", "version.published")
	versionID := uploadVersionToChannelAsAdminPublished(t, appName, "1.0.0", "stable", true)
	t.Cleanup(func() { serveDeleteVersion(t, authToken, versionID) })

	first := receiver.next(t)
	delivery := waitForWebhookDelivery(t, hook.ID, func(d webhooks.Delivery) bool {
		return d.Status == webhooks.StatusPending && d.Attempts == 1
	})
	assert.Equal(t, first.header.Get("X-FaynoSync-Delivery"), delivery.ID.Hex())
	require.Len(t, delivery.AttemptLog, 1)
	assert.Equal(t, http.StatusServiceUnavailable, delivery.AttemptLog[0].StatusCode)
	assert.Nil(t, delivery.LeaseUntil)
	assert.Nil(t, delivery.FinishedAt)
	require.NotNil(t, delivery.NextAttemptAt)
	wait := time.Until(*delivery.NextAttemptAt)
	assert.True(t, wait > 20*time.Second && wait <= 33*time.Second, "next attempt in ~30s, got %s", wait)

	require.Eventually(t, func() bool {
		hooks := listWebhooks(t, authToken, appID)
		return len(hooks) == 1 && hooks[0].LastDelivery != nil && hooks[0].LastDelivery.Status == "retrying"
	}, webhookWait, 100*time.Millisecond)

	page := listWebhookDeliveries(t, authToken, hook.ID)
	require.Len(t, page.Items, 1)
	assert.Equal(t, webhooks.StatusPending, page.Items[0].Status)
	assert.NotNil(t, page.Items[0].NextAttemptAt)
	receiver.expectNone(t, time.Second)
}

func TestWebhooksReportGroupEvents(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	flushReportRateLimits(t)
	const appName = "webhookreportapp"
	appID := createReportEnabledApp(t, authToken, appName)
	t.Cleanup(func() { purgeAppWebhooks(appID) })
	receiver := newWebhookReceiver(t, http.StatusOK)

	hook, secret := createWebhook(t, authToken, appID, "crashes", receiver.URL, "generic", "report_group.reopened", "report_group.created")
	key := reportKeyForApp(t, appID)
	reason := "webhook_crash"
	hash := computeReportGroupHash(appName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)
	body := reportBody(appName, rpVersion, rpChannel, rpPlatform, rpArch, rpType, reason)

	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-webhook-1", body).Code)
	created := receiver.next(t)
	assert.Equal(t, "report_group.created", created.header.Get("X-FaynoSync-Event"))
	assertWebhookSignature(t, created, secret)
	var data webhooks.ReportGroupData
	envelope := decodeWebhookEnvelope(t, created.body, &data)
	assert.Nil(t, envelope.Actor, "reports come from devices, not users")
	assert.Equal(t, webhooks.AppRef{ID: appID, Name: appName}, envelope.App)
	assert.Equal(t, hash, data.ReportGroup.GroupHash)
	assert.Equal(t, "open", data.ReportGroup.Status)
	assert.Equal(t, int64(1), data.ReportGroup.Count)
	assert.Equal(t, rpType, data.ReportGroup.Event.Type)
	assert.Equal(t, reason, data.ReportGroup.Event.Reason)
	assert.Equal(t, rpVersion, data.ReportGroup.Application.Version)
	assert.Equal(t, rpChannel, data.ReportGroup.Application.Channel)
	assert.Equal(t, rpPlatform, data.ReportGroup.System.Platform)
	assert.Equal(t, rpArch, data.ReportGroup.System.Arch)

	// Another event in an open group is counted, not announced.
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-webhook-2", body).Code)
	receiver.expectNone(t, time.Second)

	require.Equal(t, http.StatusOK, serveUpdateReportGroup(authToken, hash, `{"status":"resolved"}`).Code)
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-webhook-3", body).Code)
	reopened := receiver.next(t)
	assert.Equal(t, "report_group.reopened", reopened.header.Get("X-FaynoSync-Event"))
	data = webhooks.ReportGroupData{}
	decodeWebhookEnvelope(t, reopened.body, &data)
	assert.Equal(t, hash, data.ReportGroup.GroupHash)
	assert.Equal(t, "open", data.ReportGroup.Status)
	assert.Equal(t, int64(3), data.ReportGroup.Count)

	// A reopened group is open again: the next event is counted only.
	require.Equal(t, http.StatusAccepted, ingestWithKey(key, "dev-webhook-4", body).Code)
	receiver.expectNone(t, time.Second)
	assert.Len(t, webhookDeliveries(t, hook.ID), 2)
}

func TestWebhooksRemovedWithApp(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	appID := createReportEnabledApp(t, authToken, "webhookgoneapp")
	t.Cleanup(func() { purgeAppWebhooks(appID) })
	receiver := newWebhookReceiver(t, http.StatusOK)

	hook, _ := createWebhook(t, authToken, appID, "gone", receiver.URL, "generic", "version.published")
	require.Equal(t, http.StatusOK, serveWebhookAPI(t, authToken, "POST", "/webhooks/"+hook.ID+"/test", "").Code)
	receiver.next(t)
	require.Len(t, webhookDeliveries(t, hook.ID), 1)

	w := serveWebhookAPI(t, authToken, "DELETE", "/app/delete?id="+appID, "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	oid, err := primitive.ObjectIDFromHex(appID)
	require.NoError(t, err)
	hooks, err := mongoDatabase.Collection("webhooks").CountDocuments(context.TODO(), bson.M{"app_id": oid})
	require.NoError(t, err)
	assert.Zero(t, hooks)
	assert.Empty(t, webhookDeliveries(t, hook.ID))
}

// newDiscordReceiver answers like Discord: a POST with wait=true returns the message id.
func newDiscordReceiver(t *testing.T) *webhookReceiver {
	t.Helper()
	r := &webhookReceiver{requests: make(chan webhookRequest, 32)}
	var posted atomic.Int64
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.requests <- webhookRequest{method: req.Method, path: req.URL.Path, query: req.URL.Query(), header: req.Header.Clone(), body: body}
		if req.Method == http.MethodPost {
			_, _ = fmt.Fprintf(w, `{"id":"%d"}`, 5000+posted.Add(1))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(r.Close)
	return r
}

type discordCard struct {
	Title  string `json:"title"`
	Color  int    `json:"color"`
	Fields []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"fields"`
	Footer struct {
		Text string `json:"text"`
	} `json:"footer"`
}

func discordCardOf(t *testing.T, req webhookRequest) discordCard {
	t.Helper()
	var body struct {
		Embeds []discordCard `json:"embeds"`
	}
	require.NoError(t, json.Unmarshal(req.body, &body), string(req.body))
	require.Len(t, body.Embeds, 1)
	return body.Embeds[0]
}

func (c discordCard) field(name string) string {
	for _, field := range c.Fields {
		if field.Name == name {
			return field.Value
		}
	}
	return ""
}

func addArtifactToVersion(t *testing.T, versionID, appName, version, fileName string) {
	t.Helper()
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", filepath.Base(fileName))
	require.NoError(t, err)
	content, err := os.ReadFile(fileName)
	require.NoError(t, err)
	_, err = part.Write(content)
	require.NoError(t, err)
	dataPart, err := writer.CreateFormField("data")
	require.NoError(t, err)
	payload := fmt.Sprintf(`{"id": "%s", "app_name": "%s", "version": "%s", "channel": "stable", "publish": false, "critical": false, "platform": "universalPlatform", "arch": "universalArch"}`, versionID, appName, version)
	_, err = dataPart.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	req, err := http.NewRequest("POST", "/apps/update", body)
	require.NoError(t, err)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+authToken)
	w := httptest.NewRecorder()
	webhookRouter().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

// One Discord message per version: posted on the first upload, edited by the next upload, the
// publish and the deletion, with the state in the real Redis.
func TestWebhooksDiscordCardEditedInPlace(t *testing.T) {
	allowWebhookPrivateNetworks(t, true)
	const appName = "webhookcardapp"
	appID := createReportEnabledApp(t, authToken, appName)
	t.Cleanup(func() { purgeAppWebhooks(appID) })

	discord := newDiscordReceiver(t)
	generic := newWebhookReceiver(t, http.StatusOK)
	card, _ := createWebhook(t, authToken, appID, "builds", discord.URL+"/api/webhooks/9/tok?thread_id=77", "discord", "version.uploaded", "version.published")
	createWebhook(t, authToken, appID, "ci", generic.URL+"/hooks", "generic", "version.uploaded")

	versionID := uploadVersionToChannelAsAdmin(t, appName, "1.0.0", "stable")
	stateKey := "webhook_message:" + base64.RawURLEncoding.EncodeToString([]byte(card.ID)) + ":" + base64.RawURLEncoding.EncodeToString([]byte(versionID))
	t.Cleanup(func() { redisClient.Del(context.TODO(), stateKey) })

	posted := discord.next(t)
	assert.Equal(t, http.MethodPost, posted.method)
	assert.Equal(t, "/api/webhooks/9/tok", posted.path)
	assert.Equal(t, "true", posted.query.Get("wait"))
	assert.Equal(t, "77", posted.query.Get("thread_id"))
	first := discordCardOf(t, posted)
	assert.Equal(t, appName+" 1.0.0 (stable)", first.Title)
	assert.Equal(t, "no", first.field("Published"))
	assert.Equal(t, 1, strings.Count(first.field("Artifacts"), "](http"), first.field("Artifacts"))
	assert.Equal(t, "version.uploaded", generic.next(t).header.Get("X-FaynoSync-Event"))

	// Saved once Discord has answered, so a moment after the request arrived.
	require.Eventually(t, func() bool {
		count, err := redisClient.Exists(context.TODO(), stateKey).Result()
		return err == nil && count == 1
	}, webhookWait, 50*time.Millisecond)
	state, err := redisClient.Get(context.TODO(), stateKey).Result()
	require.NoError(t, err)
	assert.JSONEq(t, `{"message_id":"5001","target":"`+strings.TrimPrefix(discord.URL, "http://")+`/api/webhooks/9?thread_id=77"}`, state, "the card is tied to the webhook and thread, not to the token")

	addArtifactToVersion(t, versionID, appName, "1.0.0", "testapp.dmg")
	edited := discord.next(t)
	assert.Equal(t, http.MethodPatch, edited.method)
	assert.Equal(t, "/api/webhooks/9/tok/messages/5001", edited.path)
	assert.Equal(t, "77", edited.query.Get("thread_id"))
	assert.Equal(t, 2, strings.Count(discordCardOf(t, edited).field("Artifacts"), "](http"), "the card grows with the version")
	assert.Equal(t, "version.uploaded", generic.next(t).header.Get("X-FaynoSync-Event"), "generic webhooks get one delivery per upload")

	setVersionPublished(t, versionID, appName, "1.0.0", true)
	published := discord.next(t)
	assert.Equal(t, http.MethodPatch, published.method)
	publishedCard := discordCardOf(t, published)
	assert.Equal(t, "yes", publishedCard.field("Published"))
	assert.Equal(t, "version.published · by admin", publishedCard.Footer.Text)

	// Not subscribed to version.deleted, but the card it shows must not keep live links.
	w := serveDeleteVersion(t, authToken, versionID)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	gone := discord.next(t)
	assert.Equal(t, http.MethodPatch, gone.method)
	goneCard := discordCardOf(t, gone)
	assert.Equal(t, appName+" 1.0.0 (stable) deleted", goneCard.Title)
	assert.NotContains(t, string(gone.body), "](http")
	// Kept until its TTL, so an event queued before the deletion edits this card instead of posting another.
	retained, err := redisClient.Get(context.TODO(), stateKey).Result()
	require.NoError(t, err, "the card state outlives the version")
	assert.Equal(t, state, retained)
	ttl, err := redisClient.TTL(context.TODO(), stateKey).Result()
	require.NoError(t, err)
	assert.Greater(t, ttl, time.Duration(0), "the card state still expires")

	events := []string{}
	for _, delivery := range webhookDeliveries(t, card.ID) {
		events = append(events, delivery.Event)
	}
	assert.ElementsMatch(t, []string{"version.uploaded", "version.uploaded", "version.published", "version.updated"}, events)
	discord.expectNone(t, 200*time.Millisecond)
	generic.expectNone(t, 200*time.Millisecond)
}

// The token is never sent to Slack here: settings are stored directly, and the slack_bot
// webhooks subscribe to an event the test never raises.
func TestWebhooksSlackBotSettings(t *testing.T) {
	const appName = "webhookslackapp"
	appID := createReportEnabledApp(t, authToken, appName)
	t.Cleanup(func() {
		purgeAppWebhooks(appID)
		_, _ = webhooks.DeleteSlackSettings(context.TODO(), mongoDatabase, "admin")
	})
	_, _ = webhooks.DeleteSlackSettings(context.TODO(), mongoDatabase, "admin")
	slackBotBody := func(channel string, events ...string) string {
		body, err := json.Marshal(map[string]any{"app_id": appID, "name": "bot", "format": "slack_bot", "channel": channel, "events": events})
		require.NoError(t, err)
		return string(body)
	}

	t.Run("not configured", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "GET", "/settings/slack", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.JSONEq(t, `{"configured": false}`, w.Body.String())

		w = serveWebhookAPI(t, authToken, "POST", "/webhooks", slackBotBody("#releases", "tuf.bump.failed"))
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.JSONEq(t, `{"error":"configure the Slack bot in Settings"}`, w.Body.String())

		for body, status := range map[string]int{
			`{"token": "xoxp-user-token"}`:         http.StatusBadRequest,
			`{"token": "xoxb-a b"}`:                http.StatusBadRequest,
			`{"default_channel": "#rel"}`:          http.StatusBadRequest,
			`{"token": "", "default_channel": ""}`: http.StatusBadRequest,
			`not json`:                             http.StatusBadRequest,
		} {
			w := serveWebhookAPI(t, authToken, "PUT", "/settings/slack", body)
			assert.Equal(t, status, w.Code, "%s: %s", body, w.Body.String())
		}
		_, err := webhooks.GetSlackSettings(context.TODO(), mongoDatabase, "admin")
		assert.ErrorIs(t, err, webhooks.ErrSlackNotConfigured, "nothing is stored")
	})

	t.Run("admin only", func(t *testing.T) {
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			w := serveWebhookAPI(t, teamUserToken, method, "/settings/slack", `{"default_channel": "#x"}`)
			assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s", method, w.Body.String())
		}
	})

	require.NoError(t, webhooks.SaveSlackSettings(context.TODO(), mongoDatabase, &webhooks.SlackSettings{
		Owner: "admin", BotToken: "xoxb-integration-secret", TeamID: "T1", TeamName: "Acme",
		BotUserID: "U1", BotUserName: "faynosync", UpdatedAt: time.Now().UTC(), UpdatedBy: "admin",
	}))
	var rawSettings bson.M
	require.NoError(t, mongoDatabase.Collection("slack_settings").FindOne(context.TODO(), bson.M{"owner": "admin"}).Decode(&rawSettings))
	sealedToken, _ := rawSettings["bot_token"].(string)
	assert.True(t, strings.HasPrefix(sealedToken, "v1:"), "the token is stored sealed: %q", sealedToken)
	assert.NotContains(t, sealedToken, "xoxb-integration-secret")

	t.Run("configured, the token is never returned", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "PUT", "/settings/slack", `{"default_channel": "#releases"}`)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.NotContains(t, w.Body.String(), "xoxb-integration-secret")

		w = serveWebhookAPI(t, authToken, "GET", "/settings/slack", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.NotContains(t, w.Body.String(), "xoxb-integration-secret")
		var view webhooks.SlackSettingsView
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &view))
		assert.True(t, view.Configured)
		assert.Equal(t, "Acme", view.TeamName)
		assert.Equal(t, "faynosync", view.BotUserName)
		assert.Equal(t, "#releases", view.DefaultChannel)

		stored, err := webhooks.GetSlackSettings(context.TODO(), mongoDatabase, "admin")
		require.NoError(t, err)
		assert.Equal(t, "xoxb-integration-secret", stored.BotToken, "changing the default channel keeps the token")

		w = serveWebhookAPI(t, authToken, "PUT", "/settings/slack", `{"default_channel": "not a channel"}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	})

	var hook webhooks.WebhookView
	t.Run("slack_bot webhook", func(t *testing.T) {
		invalid := map[string]string{
			"url instead of channel": `{"app_id":"` + appID + `","name":"bot","format":"slack_bot","url":"https://hooks.slack.com/services/T/B/X","channel":"#releases","events":["tuf.bump.failed"]}`,
			"no channel":             slackBotBody("", "tuf.bump.failed"),
			"channel name without #": slackBotBody("releases", "tuf.bump.failed"),
			"channel with spaces":    slackBotBody("#rel eases", "tuf.bump.failed"),
			"channel on discord":     `{"app_id":"` + appID + `","name":"d","format":"discord","url":"https://discord.com/api/webhooks/1/t","channel":"#x","events":["tuf.bump.failed"]}`,
			"uploaded on incoming":   webhookCreateBody(t, appID, "n", "https://hooks.slack.com/services/T/B/X", "slack", "version.uploaded"),
		}
		for name, body := range invalid {
			w := serveWebhookAPI(t, authToken, "POST", "/webhooks", body)
			assert.Equal(t, http.StatusBadRequest, w.Code, "%s: %s", name, w.Body.String())
		}

		w := serveWebhookAPI(t, authToken, "POST", "/webhooks", slackBotBody(" C0123ABCD ", "tuf.bump.failed", "version.uploaded"))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var resp struct {
			Webhook webhooks.WebhookView `json:"webhook"`
			Secret  string               `json:"secret"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		hook = resp.Webhook
		assert.Equal(t, "slack_bot", hook.Format)
		assert.Equal(t, "C0123ABCD", hook.Channel)
		assert.Empty(t, hook.URL)
		assert.Empty(t, resp.Secret)
		assert.Equal(t, []string{"version.uploaded", "tuf.bump.failed"}, hook.Events)

		for body, status := range map[string]int{
			`{"channel": "#builds"}`:                            http.StatusOK,
			`{"channel": "builds"}`:                             http.StatusBadRequest,
			`{"url": "https://hooks.slack.com/services/T/B/X"}`: http.StatusBadRequest,
			`{"format": "slack"}`:                               http.StatusBadRequest,
		} {
			w := serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+hook.ID, body)
			assert.Equal(t, status, w.Code, "%s: %s", body, w.Body.String())
		}
		assert.Equal(t, "#builds", listWebhooks(t, authToken, appID)[0].Channel)
	})

	// To verify: in PutSlackSettings skip the Token check when no token is sent; the stored
	// token is replaced and the channel-only change answers 200.
	t.Run("a token the key does not open", func(t *testing.T) {
		key := viper.GetString(webhooks.EnvSecretsKey)
		viper.Set(webhooks.EnvSecretsKey, "another-secrets-encryption-key-0123456789")
		t.Cleanup(func() { viper.Set(webhooks.EnvSecretsKey, key) })
		rawSlackSettings := func() bson.M {
			var doc bson.M
			require.NoError(t, mongoDatabase.Collection("slack_settings").FindOne(context.TODO(), bson.M{"owner": "admin"}).Decode(&doc))
			return doc
		}
		before := rawSlackSettings()

		w := serveWebhookAPI(t, authToken, "GET", "/settings/slack", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var view webhooks.SlackSettingsView
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &view))
		assert.True(t, view.Configured)
		assert.Contains(t, view.Problem, "cannot be decrypted with SECRETS_ENCRYPTION_KEY; save the token again in Settings")

		w = serveWebhookAPI(t, authToken, "PUT", "/settings/slack", `{"default_channel": "#elsewhere"}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "token is required: Slack bot token: a stored secret cannot be decrypted")
		after := rawSlackSettings()
		assert.Equal(t, before["bot_token"], after["bot_token"], "the sealed token stays")
		assert.Equal(t, before["default_channel"], after["default_channel"])

		w = serveWebhookAPI(t, authToken, "POST", "/webhooks", slackBotBody("#releases", "tuf.bump.failed"))
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "save the token again in Settings")
		w = serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+hook.ID, `{"channel": "#other"}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, "an enabled webhook needs a readable token: %s", w.Body.String())
	})

	t.Run("removing the token", func(t *testing.T) {
		w := serveWebhookAPI(t, authToken, "DELETE", "/settings/slack", "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.JSONEq(t, `{"deleted": true}`, w.Body.String())

		disabled := `{"app_id":"` + appID + `","name":"later","format":"slack_bot","channel":"#releases","enabled":false,"events":["tuf.bump.failed"]}`
		w = serveWebhookAPI(t, authToken, "POST", "/webhooks", disabled)
		require.Equal(t, http.StatusCreated, w.Code, "a disabled one can be created before the token: %s", w.Body.String())
		var created struct {
			Webhook webhooks.WebhookView `json:"webhook"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
		assert.False(t, created.Webhook.Enabled)
		serveWebhookAPI(t, authToken, "DELETE", "/webhooks/"+created.Webhook.ID, "")

		w = serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+hook.ID, `{"channel": "#other"}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, "an enabled slack_bot webhook needs the token: %s", w.Body.String())
		w = serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+hook.ID, `{"enabled": false}`)
		assert.Equal(t, http.StatusOK, w.Code, "it can still be disabled: %s", w.Body.String())
		w = serveWebhookAPI(t, authToken, "PATCH", "/webhooks/"+hook.ID, `{"enabled": true}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	})
}

func TestRegenerateReportKeyTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/report-keys/regenerate", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.RegenerateReportKey(c)
	})

	payload := `{"app_id": "` + idTestappApp + `"}`
	req, err := http.NewRequest("POST", "/report-keys/regenerate", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, idTestappApp, response["app_id"])
	assert.NotEqual(t, keyValueReportKeyTestapp, response["key_value"].(string))
	assert.True(t, strings.HasPrefix(response["key_value"].(string), utils.ReportKeyPrefix))
	assert.Len(t, response["key_value"].(string), len(utils.ReportKeyPrefix)+64)
	// keyValueReportKeyTestapp = response["key_value"].(string)
}

func TestListReportKeysAdminUserBeforeTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/report-keys/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.ListReportKeys(c)
	})

	req, err := http.NewRequest("GET", "/report-keys/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	type ReportKeyResponse struct {
		ReportKeys []model.ReportKeyListItem `json:"report_keys"`
	}
	var actual ReportKeyResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	if !assert.Len(t, actual.ReportKeys, 2) {
		t.Fatal("Expected 2 report keys")
	}
	for _, item := range actual.ReportKeys {
		assert.Contains(t, []string{"testapp", "public testapp"}, item.AppName)
		assert.True(t, strings.HasPrefix(item.KeyValue, utils.ReportKeyPrefix))
		assert.Len(t, item.KeyValue, len(utils.ReportKeyPrefix)+64)
	}
}

func TestListReportKeysTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/report-keys/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.ListReportKeys(c)
	})

	req, err := http.NewRequest("GET", "/report-keys/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	type ReportKeyResponse struct {
		ReportKeys []model.ReportKeyListItem `json:"report_keys"`
	}
	var actual ReportKeyResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	if !assert.Len(t, actual.ReportKeys, 1) {
		return
	}
	item := actual.ReportKeys[0]
	assert.Equal(t, "testapp", item.AppName)
	assert.True(t, strings.HasPrefix(item.KeyValue, utils.ReportKeyPrefix))
	assert.Len(t, item.KeyValue, len(utils.ReportKeyPrefix)+64)
}

func TestUpdateAppUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.UpdateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"id": "%s", "app":"newApp"}`, idTestappApp)
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/update endpoint
	req, err := http.NewRequest("POST", "/app/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateAppResult.Updated" key in the response
	updated, exists := response["updateAppResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

func TestUpdateChannelUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceChannels, mongoDatabase), func(c *gin.Context) {
		handler.UpdateChannel(c)
	})

	payload := fmt.Sprintf(`{"id": "%s", 
		"channel":"newChannel"
	}`, idStableChannel)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/update endpoint
	req, err := http.NewRequest("POST", "/channel/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateChannelResult.Updated" key in the response
	updated, exists := response["updateChannelResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

func TestUpdatePlatformUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourcePlatforms, mongoDatabase), func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{"id": "%s", 
		"platform":"newPlatform",
		"updaters": [
			{ "type": "manual", "default": true }
		]
	}`, platformId)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updatePlatformResult.Updated" key in the response
	updated, exists := response["updatePlatformResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

func TestUpdateArchUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /arch/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/update", utils.CheckPermission(utils.PermissionEdit, utils.ResourceArchs, mongoDatabase), func(c *gin.Context) {
		handler.UpdateArch(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"arch":"newArch"
	}`, archId)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /arch/update endpoint
	req, err := http.NewRequest("POST", "/arch/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateArchResult.Updated" key in the response
	updated, exists := response["updateArchResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

func TestFailedAppCreateTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/create route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/create", utils.CheckPermission(utils.PermissionCreate, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.CreateApp(c)
	})

	payload := `{
		"app_name": "teamapp2"
	}`
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /app/create endpoint
	req, err := http.NewRequest("POST", "/app/create", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check the response status code.
	assert.Equal(t, http.StatusForbidden, w.Code)

	expected := `{"error":"Permission denied"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteTeamUserApp(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/app/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.DeleteApp(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/app/delete?id="+idTeamApp, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}
func TestDeleteTeamUserChannel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/channel/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceChannels, mongoDatabase), func(c *gin.Context) {
		handler.DeleteChannel(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/channel/delete?id="+idTeamChannel, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteChannelResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteTeamUserPlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourcePlatforms, mongoDatabase), func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+idTeamPlatform, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deletePlatformResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteTeamUserArch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/arch/delete", utils.CheckPermission(utils.PermissionDelete, utils.ResourceArchs, mongoDatabase), func(c *gin.Context) {
		handler.DeleteArch(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/arch/delete?id="+idTeamArch, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteArchResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestFailedUpdateAdminUserUsingTeamUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /admin/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/admin/update", func(c *gin.Context) {
		handler.UpdateAdmin(c)
	})

	payload := fmt.Sprintf(`{"id": "%s", "username":"admin", "password":"password1234"}`, adminID)
	fmt.Println(payload)

	// Create a POST request to the /admin/update endpoint
	req, err := http.NewRequest("POST", "/admin/update", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+teamUserToken)
	// Set the Content-Type header for application/json
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected status %d; got %d", http.StatusForbidden, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"Username mismatch"}`
	assert.Equal(t, expected, w.Body.String())
}

// TestDeleteTeamUser tests deleting the team user
func TestDeleteTeamUser(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/user/delete", utils.AuthMiddleware(mongoDatabase), utils.AdminOnlyMiddleware(mongoDatabase), func(c *gin.Context) {
		handler.DeleteTeamUser(c)
	})

	// Now delete the team user
	type DeleteTeamUserRequest struct {
		UserID string `json:"id"`
	}

	payload := DeleteTeamUserRequest{
		UserID: teamUserID,
	}

	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		log.Fatal(err)
	}
	jsonString := string(jsonBytes)
	fmt.Println(jsonString)
	req, err := http.NewRequest("DELETE", "/user/delete", bytes.NewBufferString(jsonString))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+authToken)

	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)
	var response map[string]interface{}
	// Check the response status code
	assert.Equal(t, http.StatusOK, w.Code)
	fmt.Println("ITS HERE", w.Body.String())
	// Parse the response
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"message":"Team user deleted successfully"}`
	assert.Equal(t, expected, w.Body.String())
}

var uploadedAppIDsWithIntermediate []string

func TestMultipleUploadWithIntermediate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the upload endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/upload", func(c *gin.Context) {
		handler.UploadApp(c)
	})

	// Create a file to upload (you can replace this with a test file path).
	filePaths := []string{"testapp.dmg", "testapp.pkg", "LICENSE"}
	for _, filePath := range filePaths {
		file, err := os.Open(filePath)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		combinations := []struct {
			AppName      string
			AppVersion   string
			ChannelName  string
			Published    bool
			Critical     bool
			Intermediate bool
			Platform     string
			Arch         string
		}{
			{"newApp", "0.0.6.135", "nightly", true, false, false, "secondPlatform", "secondArch"},
			{"newApp", "0.0.7.137", "nightly", true, false, true, "secondPlatform", "secondArch"},
			{"newApp", "0.0.8.136", "nightly", true, false, false, "secondPlatform", "secondArch"},
			{"newApp", "0.0.9.137", "nightly", true, true, true, "secondPlatform", "secondArch"},
			{"newApp", "0.0.10.138", "nightly", true, false, false, "secondPlatform", "secondArch"},
		}

		// Iterate through the combinations and upload the file for each combination.
		for _, combo := range combinations {
			w := httptest.NewRecorder()
			// Reset the request body for each iteration.
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			part, err := writer.CreateFormFile("file", filepath.Base(filePath))
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(part, file)
			if err != nil {
				t.Fatal(err)
			}
			dataPart, err := writer.CreateFormField("data")
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"app_name": "%s", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "intermediate": %v, "platform": "%s", "arch": "%s"}`, combo.AppName, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Intermediate, combo.Platform, combo.Arch)
			_, err = dataPart.Write([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}

			// Close the writer to finalize the form
			err = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			// Create a POST request for the /upload endpoint with the current combination.
			req, err := http.NewRequest("POST", "/upload", body)
			if err != nil {
				t.Fatal(err)
			}

			// Set the Content-Type header for multipart/form-data.
			req.Header.Set("Content-Type", writer.FormDataContentType())

			// Set the Authorization header.
			req.Header.Set("Authorization", "Bearer "+authToken)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, http.StatusOK, w.Code)
			var response map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &response)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Println("Response: ", response)
			id, idExists := response["uploadResult.Uploaded"]
			assert.True(t, idExists)

			// Check if the id already exists in the uploadedAppIDs array
			exists := false
			for _, val := range uploadedAppIDsWithIntermediate {
				if val == id {
					exists = true
					break
				}
			}

			// If id does not exist in the array, append it
			if !exists {
				fmt.Println("Adding ID: ", id)
				uploadedAppIDsWithIntermediate = append(uploadedAppIDsWithIntermediate, id.(string))
			}

			assert.True(t, idExists)
			assert.NotEmpty(t, id.(string))
		}
	}
}

func TestUpdateSpecificAppWithIntermediate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	// Define the route for the update endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/apps/update", func(c *gin.Context) {
		handler.UpdateSpecificApp(c)
	})

	// Create a file to update (you can replace this with a test file path).
	filePaths := []string{"LICENSE", "LICENSE"}
	for _, filePath := range filePaths {
		file, err := os.Open(filePath)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()

		combinations := []struct {
			ID           string
			AppVersion   string
			ChannelName  string
			Published    bool
			Critical     bool
			Intermediate bool
			Platform     string
			Arch         string
			Changelog    string
		}{
			{uploadedAppIDsWithIntermediate[0], "0.0.6.135", "nightly", true, false, true, "secondPlatform", "secondArch", "### Changelog"},
		}

		// Iterate through the combinations and update the file for each combination.
		for _, combo := range combinations {
			w := httptest.NewRecorder()
			// Reset the request body for each iteration.
			body := &bytes.Buffer{}
			writer := multipart.NewWriter(body)
			// LICENSE is already stored for this version; re-sending it is rejected with 409
			// (TestUploadRejectsBeforeWriting), so only the metadata is updated here.
			// Create a POST request for the update endpoint with the current combination.
			dataPart, err := writer.CreateFormField("data")
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"id": "%s", "app_name": "newApp", "version": "%s", "channel": "%s", "publish": %v, "critical": %v, "intermediate": %v, "platform": "%s", "arch": "%s", "changelog": "%s"}`, combo.ID, combo.AppVersion, combo.ChannelName, combo.Published, combo.Critical, combo.Intermediate, combo.Platform, combo.Arch, combo.Changelog)
			_, err = dataPart.Write([]byte(payload))
			if err != nil {
				t.Fatal(err)
			}

			// Close the writer to finalize the form
			err = writer.Close()
			if err != nil {
				t.Fatal(err)
			}
			// logrus.Infoln("Body: ", body)
			req, err := http.NewRequest("POST", "/apps/update", body)
			if err != nil {
				t.Fatal(err)
			}

			// Set the Content-Type header for multipart/form-data.
			req.Header.Set("Content-Type", writer.FormDataContentType())

			// Set the Authorization header.
			req.Header.Set("Authorization", "Bearer "+authToken)
			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)
			// Check the response status code.
			assert.Equal(t, http.StatusOK, w.Code)

			// Check the response status code.
			assert.Equal(t, http.StatusOK, w.Code)

			expected := `{"updatedResult.Updated":true}`
			assert.Equal(t, expected, w.Body.String())
		}
	}
}

func TestCheckVersionWithIntermediate(t *testing.T) {
	router := gin.Default()
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/checkVersion", func(c *gin.Context) {
		handler.FindLatestVersion(c)
	})
	server := httptest.NewServer(router)
	defer server.Close()

	sdkClient := faynosync.NewClient(faynosync.Config{
		BaseURL: server.URL,
	})

	decodeScenarioValue := func(raw string) string {
		decoded, err := url.QueryUnescape(raw)
		if err != nil {
			return raw
		}
		return decoded
	}
	// Define test scenarios.
	testScenarios := []struct {
		AppName      string
		Version      string
		ChannelName  string
		ExpectedJSON map[string]interface{}
		ExpectedCode int
		Published    bool
		Platform     string
		Arch         string
		TestName     string
		Owner        string
	}{
		{
			AppName:     "newApp",
			Version:     "0.0.6.135",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				// "changelog":                "### Changelog\n",
				"critical":                 false,
				"is_intermediate_required": true,
				"update_available":         true,
				"update_url_dmg":           fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.7.137.dmg"),
				"update_url_pkg":           fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.7.137.pkg"),
				"update_url":               fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.7.137"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "secondPlatform",
			Arch:         "secondArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "newApp",
			Version:     "0.0.7.137",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"critical":                 true,
				"is_intermediate_required": true,
				"update_available":         true,
				"update_url_dmg":           fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.9.137.dmg"),
				"update_url_pkg":           fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.9.137.pkg"),
				"update_url":               fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.9.137"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "secondPlatform",
			Arch:         "secondArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "newApp",
			Version:     "0.0.8.136",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"critical":                 true,
				"is_intermediate_required": true,
				"update_available":         true,
				"update_url_dmg":           fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.9.137.dmg"),
				"update_url_pkg":           fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.9.137.pkg"),
				"update_url":               fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.9.137"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "secondPlatform",
			Arch:         "secondArch",
			TestName:     "NightlyUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "newApp",
			Version:     "0.0.9.137",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"critical":         false,
				"update_available": true,
				"update_url_dmg":   fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.10.138.dmg"),
				"update_url_pkg":   fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.10.138.pkg"),
				"update_url":       fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.10.138"),
			},
			ExpectedCode: http.StatusOK,
			Platform:     "secondPlatform",
			Arch:         "secondArch",
			TestName:     "StableUpdateAvailable",
			Owner:        "admin",
		},
		{
			AppName:     "newApp",
			Version:     "0.0.10.138",
			ChannelName: "nightly",
			ExpectedJSON: map[string]interface{}{
				"update_available":  false,
				"critical":          false,
				"possible_rollback": false,
				"update_url_dmg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.10.138.dmg"),
				"update_url_pkg":    fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.10.138.pkg"),
				"update_url":        fmt.Sprintf("%s/%s%s", apiUrl, "download?key=", "newApp-admin%2Fnightly%2FsecondPlatform%2FsecondArch%2FnewApp-0.0.10.138"),
			},
			ExpectedCode: http.StatusOK,
			// Published:    false,
			Platform: "secondPlatform",
			Arch:     "secondArch",
			TestName: "StableUpdateAvailable",
			Owner:    "admin",
		},
	}

	for _, scenario := range testScenarios {
		t.Run(scenario.TestName, func(t *testing.T) {
			w := httptest.NewRecorder()

			// Create a GET request for checking the version.
			req, err := http.NewRequest("GET", fmt.Sprintf("/checkVersion?app_name=%s&version=%s&channel=%s&platform=%s&arch=%s&owner=%s", scenario.AppName, scenario.Version, scenario.ChannelName, scenario.Platform, scenario.Arch, scenario.Owner), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(utils.DownloadTokenHeader, testappDownloadToken(t, scenario.ChannelName))

			// Serve the request using the Gin router.
			router.ServeHTTP(w, req)

			// Check the response status code.
			assert.Equal(t, scenario.ExpectedCode, w.Code)

			var actual map[string]interface{}
			err = json.Unmarshal(w.Body.Bytes(), &actual)
			if err != nil {
				t.Fatal(err)
			}

			// Compare the response with the expected values.
			assert.Equal(t, scenario.ExpectedJSON, actual)
			sdkResp, err := sdkClient.CheckForUpdates(
				context.Background(),
				faynosync.CheckOptions{
					Owner:    decodeScenarioValue(scenario.Owner),
					AppName:  decodeScenarioValue(scenario.AppName),
					Version:  decodeScenarioValue(scenario.Version),
					Channel:  decodeScenarioValue(scenario.ChannelName),
					Platform: decodeScenarioValue(scenario.Platform),
					Arch:     decodeScenarioValue(scenario.Arch),
					DownloadToken: scenarioDownloadToken(t, decodeScenarioValue(scenario.AppName),
						decodeScenarioValue(scenario.ChannelName)),
				},
			)
			require.NoError(t, err)
			assertSDKMatchesScenario(t, scenario.ExpectedJSON, sdkResp)
		})
	}
}

func TestMultipleDeleteWithIntermediate(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))

	// Define the route for the /apps/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/apps/delete", func(c *gin.Context) {
		handler.DeleteSpecificVersionOfApp(c)
	})

	// Iterate over the uploadedAppIDs and send a DELETE request for each ID.
	for _, appID := range uploadedAppIDsWithIntermediate {
		w := httptest.NewRecorder()

		req, err := http.NewRequest("DELETE", "/apps/delete?id="+appID, nil)
		if err != nil {
			t.Fatal(err)
		}

		// Set the Authorization header.
		req.Header.Set("Authorization", "Bearer "+authToken)
		// Serve the request using the Gin router.
		router.ServeHTTP(w, req)

		// Check the response status code for each request.
		assert.Equal(t, http.StatusOK, w.Code)

		expected := `{"deleteSpecificAppResult.DeletedCount":1}`
		assert.Equal(t, expected, w.Body.String())
	}
}

func TestUpdateChannel(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /channel/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/channel/update", func(c *gin.Context) {
		handler.UpdateChannel(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"channel":"unstable"
	}`, idStableChannel)

	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /channel/update endpoint
	req, err := http.NewRequest("POST", "/channel/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateChannelResult.Updated" key in the response
	updated, exists := response["updateChannelResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}
func TestListChannelsWhenExist(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/channel/list", func(c *gin.Context) {
		handler.ListChannels(c)
	})

	// Create a POST request for the /channel/list endpoint.
	req, err := http.NewRequest("GET", "/channel/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type ChannelInfo struct {
		ID          string `json:"ID"`
		ChannelName string `json:"ChannelName"`
		Updated_at  string `json:"Updated_at"`
	}
	type ChannelResponse struct {
		Channels []ChannelInfo `json:"channels"`
	}

	expected := []ChannelInfo{
		{
			ChannelName: "nightly",
		},
		{
			ChannelName: "unstable",
		},
	}
	var actual ChannelResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (ChannelName) for each item in the response.
	for i, expectedChannel := range expected {
		assert.Equal(t, expectedChannel.ChannelName, actual.Channels[i].ChannelName)
	}
}

func TestDeleteNightlyChannel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/channel/delete", func(c *gin.Context) {
		handler.DeleteChannel(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/channel/delete?id="+idNightlyChannel, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteChannelResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteStableChannel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /channel/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/channel/delete", func(c *gin.Context) {
		handler.DeleteChannel(c)
	})

	// Create a DELETE request for the /channel/delete endpoint.
	req, err := http.NewRequest("DELETE", "/channel/delete?id="+idStableChannel, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteChannelResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteSecondPlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /platform/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+secondPlatformId, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deletePlatformResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestUpdatePlatform(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"platform":"newPlatform",
		"updaters": [
			{ "type": "manual", "default": true }
		]
	}`, platformId)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateChannelResult.Updated" key in the response
	updated, exists := response["updatePlatformResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

func TestFailedUpdatePlatform(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /platform/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/platform/update", func(c *gin.Context) {
		handler.UpdatePlatform(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"platform":"new * Platform",
		"updaters": [
			{ "type": "manual", "default": true }
		]
	}`, platformId)

	body := bytes.NewReader([]byte(payload))
	// Create a POST request to the /platform/update endpoint
	req, err := http.NewRequest("POST", "/platform/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 400).
	assert.Equal(t, http.StatusBadRequest, w.Code)

	// Check the response body for the desired error message.
	expectedErrorMessage := `{"error":"invalid platform name"}`
	assert.Equal(t, expectedErrorMessage, w.Body.String())
}

func TestDeletePlatformWindows(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /platform/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+platformIdWindows, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deletePlatformResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeletePlatformMacos(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /platform/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+platformIdMacos, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deletePlatformResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeletePlatformMacosTauri(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /platform/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+platformIdMacosTauri, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deletePlatformResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeletePlatformMacosSquirrel(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /platform/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+platformIdMacosSquirrel, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deletePlatformResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestListPlatformsWhenExist(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/platform/list", func(c *gin.Context) {
		handler.ListPlatforms(c)
	})

	// Create a POST request for the /platform/list endpoint.
	req, err := http.NewRequest("GET", "/platform/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type PlatformInfo struct {
		ID           string `json:"ID"`
		PlatformName string `json:"PlatformName"`
		Updated_at   string `json:"Updated_at"`
	}
	type PlatformResponse struct {
		Platforms []PlatformInfo `json:"platforms"`
	}

	expected := []PlatformInfo{
		{
			PlatformName: "newPlatform",
		},
	}
	var actual PlatformResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (PlatformName) for each item in the response.
	for i, expectedPlatform := range expected {
		assert.Equal(t, expectedPlatform.PlatformName, actual.Platforms[i].PlatformName)
	}
}

func TestDeletePlatform(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /platform/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/platform/delete", func(c *gin.Context) {
		handler.DeletePlatform(c)
	})

	// Create a DELETE request for the /platform/delete endpoint.
	req, err := http.NewRequest("DELETE", "/platform/delete?id="+platformId, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deletePlatformResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}
func TestDeleteSecondArch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /arch/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/arch/delete", func(c *gin.Context) {
		handler.DeleteArch(c)
	})

	// Create a DELETE request for the /arch/delete endpoint.
	req, err := http.NewRequest("DELETE", "/arch/delete?id="+secondArchId, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteArchResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}
func TestUpdateArch(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /arch/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/arch/update", func(c *gin.Context) {
		handler.UpdateArch(c)
	})

	payload := fmt.Sprintf(`{
		"id": "%s", 
		"arch":"newArch"
	}`, archId)
	body := bytes.NewReader([]byte(payload))

	// Create a POST request to the /arch/update endpoint
	req, err := http.NewRequest("POST", "/arch/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for JSON
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateChannelResult.Updated" key in the response
	updated, exists := response["updateArchResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}
func TestListArchsWhenExist(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /arch/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/arch/list", func(c *gin.Context) {
		handler.ListArchs(c)
	})

	// Create a POST request for the /arch/list endpoint.
	req, err := http.NewRequest("GET", "/arch/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type ArchInfo struct {
		ID         string `json:"ID"`
		ArchID     string `json:"ArchID"`
		Updated_at string `json:"Updated_at"`
	}
	type ArchResponse struct {
		Archs []ArchInfo `json:"archs"`
	}

	expected := []ArchInfo{
		{
			ArchID: "newArch",
		},
	}
	var actual ArchResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (ArchID) for each item in the response.
	for i, expectedArch := range expected {
		assert.Equal(t, expectedArch.ArchID, actual.Archs[i].ArchID)
	}
}

func TestDeleteArch(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /arch/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/arch/delete", func(c *gin.Context) {
		handler.DeleteArch(c)
	})

	// Create a DELETE request for the /arch/delete endpoint.
	req, err := http.NewRequest("DELETE", "/arch/delete?id="+archId, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteArchResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}
func TestUpdateApp(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /app/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/app/update", func(c *gin.Context) {
		handler.UpdateApp(c)
	})

	// Create multipart/form-data request body
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	// Add a field for the channel to the form
	dataPart, err := writer.CreateFormField("data")
	if err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"id": "%s", "app":"newApp", "tuf": "false", "reports": "false"}`, idTestappApp)
	_, err = dataPart.Write([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	// Close the writer to finalize the form data
	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	// Create a POST request to the /app/update endpoint
	req, err := http.NewRequest("POST", "/app/update", body)
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for multipart/form-data
	req.Header.Set("Content-Type", writer.FormDataContentType())

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check for the presence of the "updateAppResult.Updated" key in the response
	updated, exists := response["updateAppResult.Updated"]
	assert.True(t, exists)
	assert.True(t, updated.(bool))
}

func TestListReportKeysNoValuesAfterUpdateAppReportsToFalse(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/report-keys/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.ListReportKeys(c)
	})

	req, err := http.NewRequest("GET", "/report-keys/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	type ReportKeyResponse struct {
		ReportKeys []model.ReportKeyListItem `json:"report_keys"`
	}
	var actual ReportKeyResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	if !assert.Len(t, actual.ReportKeys, 1) {
		return
	}
	item := actual.ReportKeys[0]
	assert.Equal(t, "public testapp", item.AppName)
	assert.True(t, strings.HasPrefix(item.KeyValue, utils.ReportKeyPrefix))
	assert.Len(t, item.KeyValue, len(utils.ReportKeyPrefix)+64)
}

func TestListAppsWhenExist(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/list endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/app/list", func(c *gin.Context) {
		handler.ListApps(c)
	})

	// Create a GET request for the /app/list endpoint.
	req, err := http.NewRequest("GET", "/app/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)
	type AppInfo struct {
		ID         string `json:"ID"`
		AppName    string `json:"AppName"`
		Reports    bool   `json:"Reports"`
		Tuf        bool   `json:"Tuf"`
		Updated_at string `json:"Updated_at"`
	}
	type AppResponse struct {
		Apps []AppInfo `json:"apps"`
	}

	expected := []AppInfo{
		{
			AppName: "newApp",
			Reports: false,
			Tuf:     false,
		},
	}
	var actual AppResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}

	// Compare the relevant fields (ChannelName) for each item in the response.
	for i, expectedApp := range expected {
		assert.Equal(t, expectedApp.AppName, actual.Apps[i].AppName)
		assert.Equal(t, expectedApp.Reports, actual.Apps[i].Reports)
		assert.Equal(t, expectedApp.Tuf, actual.Apps[i].Tuf)
	}
}

func TestDeleteAppMeta(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/app/delete", func(c *gin.Context) {
		handler.DeleteApp(c)
	})

	// Create a DELETE request for the /app/delete endpoint.
	req, err := http.NewRequest("DELETE", "/app/delete?id="+idTestappApp, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeleteAppMetaUpdaters(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/app/delete", func(c *gin.Context) {
		handler.DeleteApp(c)
	})

	// Create a DELETE request for the /app/delete endpoint.
	req, err := http.NewRequest("DELETE", "/app/delete?id="+idTestappAppWithUpdaters, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}

func TestDeletePublicAppMeta(t *testing.T) {

	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the route for the /app/delete endpoint.
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.DELETE("/app/delete", func(c *gin.Context) {
		handler.DeleteApp(c)
	})

	// Deleting an app leaves its report key behind, so turn reports off first.
	setAppReports(t, authToken, idPublicTestappApp, "public testapp", false)

	// Create a DELETE request for the /app/delete endpoint.
	req, err := http.NewRequest("DELETE", "/app/delete?id="+idPublicTestappApp, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	expected := `{"deleteAppResult.DeletedCount":1}`
	assert.Equal(t, expected, w.Body.String())
}
func TestListReportKeysNoValues(t *testing.T) {
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.GET("/report-keys/list", utils.CheckPermission(utils.PermissionEdit, utils.ResourceApps, mongoDatabase), func(c *gin.Context) {
		handler.ListReportKeys(c)
	})

	req, err := http.NewRequest("GET", "/report-keys/list", nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Authorization", "Bearer "+authToken)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	type ReportKeyResponse struct {
		ReportKeys []model.ReportKeyListItem `json:"report_keys"`
	}
	var actual ReportKeyResponse
	err = json.Unmarshal(w.Body.Bytes(), &actual)
	if err != nil {
		t.Fatal(err)
	}
	if !assert.Len(t, actual.ReportKeys, 0) {
		t.Fatal("Expected 0 report keys")
	}
}
func TestFailedUpdateAdminUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /admin/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/admin/update", func(c *gin.Context) {
		handler.UpdateAdmin(c)
	})

	payload := fmt.Sprintf(`{"id": "%s", "username":"administrator", "password":"password1234"}`, adminID)
	fmt.Println(payload)

	// Create a POST request to the /admin/update endpoint
	req, err := http.NewRequest("POST", "/admin/update", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for application/json
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected status %d; got %d", http.StatusForbidden, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"Username mismatch"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestUpdateAdminUser(t *testing.T) {
	// Initialize Gin router and recorder for the test
	router := gin.Default()
	router.Use(utils.AuthMiddleware(mongoDatabase))
	w := httptest.NewRecorder()

	// Define the handler for the /admin/update route
	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/admin/update", func(c *gin.Context) {
		handler.UpdateAdmin(c)
	})

	payload := fmt.Sprintf(`{"id": "%s", "username":"admin", "password":"password1234"}`, adminID)
	fmt.Println(payload)

	// Create a POST request to the /admin/update endpoint
	req, err := http.NewRequest("POST", "/admin/update", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}
	// Set the Authorization header.
	req.Header.Set("Authorization", "Bearer "+authToken)
	// Set the Content-Type header for application/json
	req.Header.Set("Content-Type", "application/json")

	// Serve the request using the Gin router
	router.ServeHTTP(w, req)
	logrus.Infoln("Response Body:", w.Body.String())
	// Check the response status code (expecting 200 OK)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d; got %d", http.StatusOK, w.Code)
	}

	// Parse the JSON response
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"message":"Admin updated successfully"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestFailedLoginWithOldPassword(t *testing.T) {

	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/login", func(c *gin.Context) {
		handler.Login(c)
	})

	// Create a JSON payload for the request
	payload := `{"username": "admin", "password": "password"}`

	req, err := http.NewRequest("POST", "/login", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	expected := `{"error":"invalid username or password"}`
	assert.Equal(t, expected, w.Body.String())
}

func TestSuccessfulLoginWithNewPassword(t *testing.T) {

	router := gin.Default()
	w := httptest.NewRecorder()

	handler := handler.NewAppHandler(client, appDB, mongoDatabase, redisClient, viper.GetBool("PERFORMANCE_MODE"))
	router.POST("/login", func(c *gin.Context) {
		handler.Login(c)
	})

	// Create a JSON payload for the request
	payload := `{"username": "admin", "password": "password1234"}`

	req, err := http.NewRequest("POST", "/login", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", "application/json")
	// Serve the request using the Gin router.
	router.ServeHTTP(w, req)

	// Check the response status code.
	assert.Equal(t, http.StatusOK, w.Code)

	// Parse the JSON response body to extract the token.
	var response map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &response)
	if err != nil {
		t.Fatal(err)
	}

	// Check that the "token" key exists in the response.
	token, tokenExists := response["token"]
	assert.True(t, tokenExists)

	var ok bool
	authToken, ok = token.(string)
	require.True(t, ok, w.Body.String())

	// Check that the authToken variable has been set (assuming authToken is a global variable).
	assert.NotEmpty(t, authToken)
}

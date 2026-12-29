package server

import (
	"faynoSync/server/handler"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/spf13/viper"
)

var strongSecret = strings.Repeat("k", 44)

func TestValidateSecrets(t *testing.T) {
	tests := []struct {
		name        string
		jwtSecret   string
		apiKey      string
		secretsKey  string
		releaseMode bool
		wantErr     string
	}{
		{name: "empty jwt secret", jwtSecret: "", wantErr: "JWT_SECRET is empty or shorter"},
		{name: "empty jwt secret in release", jwtSecret: "", releaseMode: true, wantErr: "JWT_SECRET is empty or shorter"},
		{name: "short jwt secret", jwtSecret: strings.Repeat("a", minJWTSecretBytes-1), wantErr: "JWT_SECRET is empty or shorter"},
		{name: "minimum length jwt secret", jwtSecret: strings.Repeat("a", minJWTSecretBytes)},
		{name: "strong secrets in release", jwtSecret: strongSecret, apiKey: "Zx81kQ0pWm2rT7vB", releaseMode: true},
		{name: "empty api key in release", jwtSecret: strongSecret, releaseMode: true},
		{name: "dev jwt secret outside release", jwtSecret: "insecure-dev-jwt-secret-do-not-use-in-production"},
		{name: "dev api key outside release", jwtSecret: strongSecret, apiKey: "insecure-dev-api-key"},
		{name: "dev jwt secret in release", jwtSecret: "insecure-dev-jwt-secret-do-not-use-in-production", releaseMode: true, wantErr: "JWT_SECRET holds the public development value"},
		{name: "dev api key in release", jwtSecret: strongSecret, apiKey: "insecure-dev-api-key", releaseMode: true, wantErr: "API_KEY holds the public development value"},
		{name: "no secrets key in release", jwtSecret: strongSecret, releaseMode: true},
		{name: "strong secrets key in release", jwtSecret: strongSecret, secretsKey: strongSecret, releaseMode: true},
		{name: "short secrets key", jwtSecret: strongSecret, secretsKey: strings.Repeat("s", 31), wantErr: "SECRETS_ENCRYPTION_KEY is shorter than 32 bytes"},
		{name: "dev secrets key outside release", jwtSecret: strongSecret, secretsKey: "insecure-dev-secrets-encryption-key-do-not-use"},
		{name: "dev secrets key in release", jwtSecret: strongSecret, secretsKey: "insecure-dev-secrets-encryption-key-do-not-use", releaseMode: true, wantErr: "SECRETS_ENCRYPTION_KEY holds the public development value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := viper.New()
			config.Set("JWT_SECRET", tt.jwtSecret)
			config.Set("API_KEY", tt.apiKey)
			config.Set("SECRETS_ENCRYPTION_KEY", tt.secretsKey)

			err := validateSecrets(config, tt.releaseMode)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// Writes a body, so a route with the limiter after its handler answers 200 and fails the test.
type stubPublicHandler struct{ handler.AppHandler }

func (stubPublicHandler) SquirrelReleases(c *gin.Context)        { c.String(http.StatusOK, "handled") }
func (stubPublicHandler) FindVelopackFeed(c *gin.Context)        { c.String(http.StatusOK, "handled") }
func (stubPublicHandler) FindLatestVersion(c *gin.Context)       { c.String(http.StatusOK, "handled") }
func (stubPublicHandler) FetchLatestVersionOfApp(c *gin.Context) { c.String(http.StatusOK, "handled") }
func (stubPublicHandler) TelemetryBeacon(c *gin.Context)         { c.String(http.StatusOK, "handled") }
func (stubPublicHandler) DownloadArtifact(c *gin.Context)        { c.String(http.StatusOK, "handled") }

func TestPublicRoutesAreRateLimited(t *testing.T) {
	gin.SetMode(gin.TestMode)
	limited := func(c *gin.Context) { c.AbortWithStatus(http.StatusTooManyRequests) }
	noTelemetryCheck := func(c *gin.Context) {}

	router := gin.New()
	registerPublicRoutes(router, stubPublicHandler{}, limited, noTelemetryCheck)

	paths := []string{
		"/update/admin/app/stable/windows/amd64/1.0.0/RELEASES",
		"/velopack/admin/app/windows/amd64/releases.stable.json",
		"/checkVersion",
		"/apps/latest",
		"/telemetry/beacon",
		"/download",
		"/download/app/app-1.0.0.zip",
	}
	if registered := len(router.Routes()); registered != len(paths) {
		t.Fatalf("%d public routes are registered, the test covers %d", registered, len(paths))
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusTooManyRequests {
				t.Fatalf("expected 429, got %d", w.Code)
			}
		})
	}
}

func TestPublicRateLimitValue(t *testing.T) {
	tests := []struct {
		raw     string
		want    int64
		wantErr bool
	}{
		{raw: "", want: 0},
		{raw: "0", want: 0},
		{raw: "120", want: 120},
		{raw: "-1", wantErr: true},
		{raw: "120/m", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			config := viper.New()
			config.Set(envPublicRateLimit, tt.raw)
			got, err := publicRateLimit(config)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("got %d, %v", got, err)
			}
		})
	}
}

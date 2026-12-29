package info

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// /checkVersion stores 1.0.0-5 as 1.0.0.5; the beacon must count the same client under the same version.
// To verify: In TelemetryBeacon pass c.Query("version") without replacing "-"; test will fail (1.0.0-5 is stored).
func TestTelemetryBeacon_HyphenVersion_CountedAsDots(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	idx := NewTelemetryAllowList()
	idx.Add("o", "a", "stable", "linux", "x64", "1.0.0.5")
	prev := telemetryAllowList.Swap(idx)
	t.Cleanup(func() { telemetryAllowList.Store(prev) })

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/telemetry/beacon", func(c *gin.Context) { TelemetryBeacon(c, rdb) })
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/telemetry/beacon?owner=o&app_name=a&version=1.0.0-5&channel=stable&platform=linux&arch=x64&is_latest=true", nil)
	req.Header.Set("X-Device-ID", "d1")
	router.ServeHTTP(w, req)
	require.Equal(t, http.StatusNoContent, w.Code)

	known, err := mr.Members("stats:o:a:known_versions")
	require.NoError(t, err)
	assert.Equal(t, []string{"1.0.0.5"}, known)

	date := time.Now().UTC().Format("2006-01-02")
	devices, err := mr.Members("stats:o:a:version_usage:" + date + ":1.0.0.5")
	require.NoError(t, err)
	assert.Equal(t, []string{"d1"}, devices)
}

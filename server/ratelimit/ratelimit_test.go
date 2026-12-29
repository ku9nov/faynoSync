package ratelimit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
)

var fixedNow = time.Unix(1_800_000_030, 0)

func setup(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	timeNow = func() time.Time { return fixedNow }
	t.Cleanup(func() { timeNow = time.Now })
	server := miniredis.RunT(t)
	return server, redis.NewClient(&redis.Options{Addr: server.Addr()})
}

func newRouter(rdb *redis.Client, perMinute int64) *gin.Engine {
	router := gin.New()
	limit := PublicPerIP(rdb, perMinute)
	// Writes a body, so a rejected request that still gets here breaks the JSON check on the 429.
	ok := func(c *gin.Context) { c.String(http.StatusOK, "handled") }
	router.GET("/checkVersion", limit, ok)
	router.GET("/velopack/:app", limit, ok)
	return router
}

func get(router *gin.Engine, path, ip string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func assertCode(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("expected %d, got %d: %s", want, w.Code, w.Body.String())
	}
}

func TestPublicPerIPRejectsOverLimit(t *testing.T) {
	server, rdb := setup(t)
	router := newRouter(rdb, 2)

	assertCode(t, get(router, "/checkVersion", "10.0.0.1"), http.StatusOK)
	assertCode(t, get(router, "/checkVersion", "10.0.0.1"), http.StatusOK)

	w := get(router, "/checkVersion", "10.0.0.1")
	assertCode(t, w, http.StatusTooManyRequests)
	if got := w.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("expected Retry-After 30, got %q", got)
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] == "" {
		t.Fatalf("expected JSON error body, got %s", w.Body.String())
	}

	for _, key := range server.Keys() {
		if ttl := server.TTL(key); ttl != time.Minute {
			t.Fatalf("expected 1m TTL on %s, got %v", key, ttl)
		}
	}
}

func TestPublicPerIPCountsSeparately(t *testing.T) {
	_, rdb := setup(t)
	router := newRouter(rdb, 1)

	assertCode(t, get(router, "/velopack/one", "10.0.0.1"), http.StatusOK)
	assertCode(t, get(router, "/velopack/two", "10.0.0.1"), http.StatusTooManyRequests)

	assertCode(t, get(router, "/velopack/one", "10.0.0.2"), http.StatusOK)
	assertCode(t, get(router, "/checkVersion", "10.0.0.1"), http.StatusOK)

	timeNow = func() time.Time { return fixedNow.Add(30 * time.Second) }
	assertCode(t, get(router, "/velopack/one", "10.0.0.1"), http.StatusOK)
}

func TestPublicPerIPDisabled(t *testing.T) {
	server, rdb := setup(t)
	router := newRouter(rdb, 0)

	for range 5 {
		assertCode(t, get(router, "/checkVersion", "10.0.0.1"), http.StatusOK)
	}
	if keys := server.Keys(); len(keys) != 0 {
		t.Fatalf("a disabled limit must not touch Redis, got %v", keys)
	}
}

func TestPublicPerIPRedisDownFailsOpen(t *testing.T) {
	server, rdb := setup(t)
	router := newRouter(rdb, 1)
	server.Close()

	for range 3 {
		assertCode(t, get(router, "/checkVersion", "10.0.0.1"), http.StatusOK)
	}
}

func TestPublicPerIPHungRedisFailsOpen(t *testing.T) {
	setup(t)
	// The kernel completes the connection, nobody ever answers.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	router := newRouter(redis.NewClient(&redis.Options{Addr: listener.Addr().String()}), 1)

	start := time.Now()
	assertCode(t, get(router, "/checkVersion", "10.0.0.1"), http.StatusOK)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("a hung Redis delayed the request by %v", elapsed)
	}
}

func TestPublicPerIPCountsHalfClosedConnections(t *testing.T) {
	_, rdb := setup(t)
	var handled atomic.Int64
	router := gin.New()
	router.GET("/checkVersion", PublicPerIP(rdb, 1), func(c *gin.Context) { handled.Add(1) })
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	for range 20 {
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(conn, "GET /checkVersion HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
		conn.(*net.TCPConn).CloseWrite()
		io.Copy(io.Discard, conn)
		conn.Close()
	}
	if got := handled.Load(); got != 1 {
		t.Fatalf("expected 1 of 20 requests to pass, got %d", got)
	}
}

func TestHitSurvivesRedisRestart(t *testing.T) {
	server, rdb := setup(t)
	limit := Limit{Key: "test", Max: 10, Window: time.Minute}

	if _, err := limit.Hit(context.Background(), rdb, fixedNow); err != nil {
		t.Fatal(err)
	}
	server.Close()
	if err := server.Restart(); err != nil {
		t.Fatal(err)
	}
	if _, err := limit.Hit(context.Background(), rdb, fixedNow); err != nil {
		t.Fatalf("a stale pooled connection must be retried, got %v", err)
	}
}

func TestClientIPKeyGroupsIPv6By64(t *testing.T) {
	key := func(ip string) string {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Request.RemoteAddr = ip + ":1234"
		return ClientIPKey(c)
	}
	a, b := key("[2001:db8:1:2:aaaa::1]"), key("[2001:db8:1:2:bbbb::2]")
	if a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("expected shared /64 bucket, got %s and %s", a, b)
	}
	if got := key("10.0.0.1"); got != "10.0.0.1" {
		t.Fatalf("expected IPv4 unchanged, got %s", got)
	}
}

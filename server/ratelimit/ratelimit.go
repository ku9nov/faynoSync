package ratelimit

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/sirupsen/logrus"
)

// The feed and download routes do not depend on Redis otherwise, so a hung Redis must not stall them.
const publicRedisTimeout = 200 * time.Millisecond

var timeNow = time.Now

// Limit is a fixed-window counter.
type Limit struct {
	Key    string
	Max    int64
	Window time.Duration
}

func (l Limit) BucketKey(now time.Time) string {
	return fmt.Sprintf("%s:%d", l.Key, now.Unix()/int64(l.Window/time.Second))
}

// Hit counts the request and reports whether it is within the limit. What to do on a Redis error is up to the caller.
func (l Limit) Hit(ctx context.Context, rdb *redis.Client, now time.Time) (bool, error) {
	key := l.BucketKey(now)
	var count *redis.IntCmd
	// Sent together, so a timeout between the two commands cannot leave a counter without a TTL. Not a transaction:
	// go-redis does not retry those on a stale connection, and the first login after a Redis restart would get 503.
	_, err := rdb.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		count = pipe.Incr(ctx, key)
		pipe.Expire(ctx, key, l.Window)
		return nil
	})
	if err != nil {
		return false, err
	}
	return count.Val() <= l.Max, nil
}

// Reject answers 429 with the number of seconds left in the current window.
func (l Limit) Reject(c *gin.Context, now time.Time, message string) {
	windowSeconds := int64(l.Window / time.Second)
	c.Header("Retry-After", strconv.FormatInt(windowSeconds-now.Unix()%windowSeconds, 10))
	c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": message})
}

// A single IPv6 host usually controls a whole /64, so per-address buckets would be trivially rotated.
func ClientIPKey(c *gin.Context) string {
	ip := net.ParseIP(c.ClientIP())
	if ip == nil {
		return c.ClientIP()
	}
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ip.String()
}

// PublicPerIP limits each route separately; perMinute 0 turns it off. It fails open on a Redis error:
// this is abuse control, so a Redis outage must not block legitimate update checks.
func PublicPerIP(rdb *redis.Client, perMinute int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if perMinute <= 0 {
			return
		}

		// WithoutCancel, otherwise a client that closes its side right after sending is never counted.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), publicRedisTimeout)
		defer cancel()

		now := timeNow()
		limit := Limit{Key: "public:rl:" + c.FullPath() + ":ip:" + ClientIPKey(c), Max: perMinute, Window: time.Minute}
		allowed, err := limit.Hit(ctx, rdb, now)
		if err != nil {
			logrus.Errorf("Public rate limit check failed (allowing request): %v", err)
			return
		}
		if !allowed {
			logrus.Debugf("Public rate limit exceeded for %s", limit.Key)
			limit.Reject(c, now, "rate limit exceeded")
		}
	}
}

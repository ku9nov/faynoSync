package sign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"faynoSync/server/ratelimit"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/sirupsen/logrus"
)

const (
	loginPerIPPerMinute       int64 = 10
	loginPerUsernamePerMinute int64 = 5
	signupPerIPPerHour        int64 = 5
	signupGlobalPerHour       int64 = 20
)

func loginIPLimit(c *gin.Context) ratelimit.Limit {
	return ratelimit.Limit{Key: "auth:rl:login:ip:" + ratelimit.ClientIPKey(c), Max: loginPerIPPerMinute, Window: time.Minute}
}

func loginUsernameLimit(username string) ratelimit.Limit {
	sum := sha256.Sum256([]byte(username))
	return ratelimit.Limit{Key: "auth:rl:login:user:" + hex.EncodeToString(sum[:]), Max: loginPerUsernamePerMinute, Window: time.Minute}
}

func signupIPLimit(c *gin.Context) ratelimit.Limit {
	return ratelimit.Limit{Key: "auth:rl:signup:ip:" + ratelimit.ClientIPKey(c), Max: signupPerIPPerHour, Window: time.Hour}
}

var timeNow = time.Now

var signupGlobalLimit = ratelimit.Limit{Key: "auth:rl:signup:global", Max: signupGlobalPerHour, Window: time.Hour}

// enforceRateLimits fails closed on a Redis error: these limits are the only brute-force
// protection for accounts that can publish server-signed artifacts.
func enforceRateLimits(c *gin.Context, rdb *redis.Client, limits []ratelimit.Limit, now time.Time) bool {
	if rdb == nil {
		return true
	}

	ctx := c.Request.Context()
	for _, l := range limits {
		allowed, err := l.Hit(ctx, rdb, now)
		if err != nil {
			logrus.Errorf("Auth rate limit check failed (rejecting request): %v", err)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "service temporarily unavailable"})
			return false
		}
		if !allowed {
			logrus.Warnf("Auth rate limit exceeded for %s from IP %s", l.Key, c.ClientIP())
			l.Reject(c, now, "too many attempts, try again later")
			return false
		}
	}

	return true
}

func resetRateLimit(ctx context.Context, rdb *redis.Client, l ratelimit.Limit, now time.Time) {
	if rdb == nil {
		return
	}
	if err := rdb.Del(ctx, l.BucketKey(now)).Err(); err != nil {
		logrus.Errorf("Failed to reset auth rate limit for %s: %v", l.Key, err)
	}
}

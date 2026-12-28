package info

import (
	"errors"
	db "faynoSync/mongod"
	"faynoSync/server/utils"
	"faynoSync/server/utils/updaters/velopack"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

const velopackFeedContentType = "application/json"

var emptyVelopackFeed = []byte(`{"Assets":[]}`)

func FindVelopackFeed(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	owner := c.Param("owner")
	app := c.Param("app")
	platform := c.Param("platform")
	arch := c.Param("arch")

	if fileName := strings.TrimPrefix(c.Param("feed"), "/"); strings.HasSuffix(fileName, ".nupkg") {
		link, channelID, err := resolveVelopackPackageLink(c.Request.Context(), database, owner, app, platform, arch, fileName)
		if err != nil {
			logrus.Debugf("velopack package lookup failed for %s/%s/%s/%s/%s: %v", owner, app, platform, arch, fileName, err)
			c.JSON(http.StatusNotFound, gin.H{"error": "velopack package not found"})
			return
		}
		if !authorizeVelopackRead(c, repository, owner, app, "", channelID) {
			c.JSON(http.StatusNotFound, gin.H{"error": "velopack package not found"})
			return
		}
		// Access is already decided above; redirecting to the /download link would check it a second time.
		if key := utils.PrivateObjectKey(link); key != "" {
			presigned, err := utils.GeneratePresignedURL(c, key, 15*time.Minute)
			if err != nil {
				logrus.Errorf("velopack package presign failed for %s/%s/%s/%s/%s: %v", owner, app, platform, arch, fileName, err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate pre-signed URL"})
				return
			}
			link = presigned
		}
		c.Redirect(http.StatusFound, link)
		return
	}

	channel, ok := parseVelopackChannel(c.Param("feed"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "invalid velopack feed path"})
		return
	}

	if id := c.Query("id"); id != "" && id != app {
		c.JSON(http.StatusNotFound, gin.H{"error": "feed id does not match app"})
		return
	}

	if !authorizeVelopackRead(c, repository, owner, app, channel, primitive.NilObjectID) {
		c.Data(http.StatusOK, velopackFeedContentType, emptyVelopackFeed)
		return
	}

	localVersion := c.Query("localVersion")

	releases, err := loadVelopackReleases(c.Request.Context(), database, owner, app, channel, platform, arch)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			logrus.Debugf("velopack feed load failed for %s/%s/%s/%s/%s: %v", owner, app, platform, arch, channel, err)
		} else {
			logrus.Errorf("velopack feed load failed for %s/%s/%s/%s/%s: %v", owner, app, platform, arch, channel, err)
		}
		c.Data(http.StatusOK, velopackFeedContentType, emptyVelopackFeed)
		return
	}

	if localVersion != "" {
		if latest := latestPublishedVersion(releases); latest != "" {
			intermediate, err := repository.RequiredIntermediateStep(c.Request.Context(), owner, app, channel, platform, arch, localVersion, latest)
			if err != nil {
				logrus.Warnf("velopack intermediate lookup failed for %s/%s/%s/%s/%s: %v", owner, app, platform, arch, channel, err)
				// An uncapped feed would take the client past the required version.
				c.Data(http.StatusOK, velopackFeedContentType, emptyVelopackFeed)
				return
			}
			if intermediate != "" {
				logrus.Debugf("velopack capping feed at intermediate version %s for localVersion %s", intermediate, localVersion)
				releases = velopack.CapAtVersion(releases, intermediate, velopack.CompareVersions)
			}
		}
	}

	feed, err := velopack.BuildFeed(app, releases)
	if err != nil {
		logrus.Errorf("velopack BuildFeed failed for %s/%s: %v", owner, app, err)
		c.Data(http.StatusOK, velopackFeedContentType, emptyVelopackFeed)
		return
	}

	c.Data(http.StatusOK, velopackFeedContentType, feed)
}

// authorizeVelopackRead applies the /checkVersion gate; callers must answer a denial exactly like an unknown app.
func authorizeVelopackRead(c *gin.Context, repository db.AppRepository, owner, app, channel string, channelID primitive.ObjectID) bool {
	ctx := c.Request.Context()
	access, err := repository.ResolveAppAccess(ctx, owner, app, channel)
	if err != nil {
		if !errors.Is(err, utils.ErrAppNotFound) {
			logrus.Errorf("velopack access lookup failed for %s/%s: %v", owner, app, err)
		}
		return false
	}
	if !channelID.IsZero() {
		access.ChannelID = channelID
	}
	allowed, err := authorizeRead(ctx, c, repository, access)
	if err != nil {
		logrus.Errorf("velopack authorization failed for %s/%s: %v", owner, app, err)
		return false
	}
	if !allowed {
		logrus.Debugf("velopack read of private app %s/%s denied", owner, app)
	}
	return allowed
}

func parseVelopackChannel(feed string) (string, bool) {
	feed = strings.TrimPrefix(feed, "/")
	if !strings.HasPrefix(feed, "releases.") || !strings.HasSuffix(feed, ".json") {
		return "", false
	}
	channel := feed[len("releases.") : len(feed)-len(".json")]
	if channel == "" || !utils.IsValidChannelName(channel) {
		return "", false
	}
	return channel, true
}

func latestPublishedVersion(releases []velopack.Release) string {
	latest := ""
	for _, r := range releases {
		if !r.Published {
			continue
		}
		if latest == "" || velopack.CompareVersions(r.Version, latest) > 0 {
			latest = r.Version
		}
	}
	return latest
}

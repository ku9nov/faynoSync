package webhook

import (
	"context"
	"errors"
	"faynoSync/server/webhooks"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/mongo"
)

type slackSettingsRequest struct {
	Token          *string `json:"token"`
	DefaultChannel *string `json:"default_channel"`
}

// The routes are admin-only: the token posts as the bot to any channel it can reach.

func GetSlackSettings(c *gin.Context, database *mongo.Database) {
	owner, ok := requesterFrom(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	settings, err := webhooks.GetSlackSettings(ctx, database, owner)
	if errors.Is(err, webhooks.ErrSlackNotConfigured) {
		c.JSON(http.StatusOK, webhooks.SlackSettingsView{})
		return
	}
	if err != nil {
		logrus.Debugf("Failed to load Slack settings of %s: %v", owner, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(http.StatusOK, settings.View())
}

// PutSlackSettings stores a token only after Slack accepted it. Without a token it changes the
// default channel and keeps the stored token, which is never sent back.
func PutSlackSettings(c *gin.Context, database *mongo.Database) {
	owner, ok := requesterFrom(c)
	if !ok {
		return
	}
	var req slackSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	settings, err := webhooks.GetSlackSettings(ctx, database, owner)
	if errors.Is(err, webhooks.ErrSlackNotConfigured) {
		settings = &webhooks.SlackSettings{Owner: owner}
	} else if err != nil {
		logrus.Debugf("Failed to load Slack settings of %s: %v", owner, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}

	if req.DefaultChannel != nil {
		channel := strings.TrimSpace(*req.DefaultChannel)
		if channel != "" {
			if channel, err = webhooks.ValidateSlackChannel(channel); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "default_" + strings.TrimPrefix(err.Error(), webhooks.ErrInvalidWebhook.Error()+": ")})
				return
			}
		}
		settings.DefaultChannel = channel
	}

	token := ""
	if req.Token != nil {
		token = strings.TrimSpace(*req.Token)
	}
	if token != "" {
		if err := webhooks.ValidateSlackToken(token); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err := webhooks.CheckSecretsKey(); err != nil {
			if !respondSecretsError(c, err) {
				logrus.Debugf("Failed to prepare the secrets key: %v", err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
			}
			return
		}
		identity, err := webhooks.VerifySlackToken(ctx, token)
		if errors.Is(err, webhooks.ErrSlackTokenRejected) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if err != nil {
			logrus.Debugf("Failed to verify the Slack token of %s: %v", owner, err)
			c.JSON(http.StatusBadGateway, gin.H{"error": webhooks.ErrSlackTokenUnverified.Error()})
			return
		}
		settings.BotToken = token
		settings.TeamID = identity.TeamID
		settings.TeamName = identity.Team
		settings.BotUserID = identity.UserID
		settings.BotUserName = identity.User
	} else {
		stored, err := settings.Token()
		if err != nil {
			if !respondSecretsError(c, err) {
				c.JSON(http.StatusBadRequest, gin.H{"error": "token is required: " + err.Error()})
			}
			return
		}
		if stored == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "token is required"})
			return
		}
	}

	settings.UpdatedAt = time.Now().UTC()
	settings.UpdatedBy = owner
	if err := webhooks.SaveSlackSettings(ctx, database, settings); err != nil {
		logrus.Debugf("Failed to save Slack settings of %s: %v", owner, err)
		if !respondSecretsError(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		}
		return
	}
	logrus.Debugf("Slack settings of %s saved (team %s, token changed: %t)", owner, settings.TeamID, token != "")
	c.JSON(http.StatusOK, settings.View())
}

func DeleteSlackSettings(c *gin.Context, database *mongo.Database) {
	owner, ok := requesterFrom(c)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	deleted, err := webhooks.DeleteSlackSettings(ctx, database, owner)
	if err != nil {
		logrus.Debugf("Failed to delete Slack settings of %s: %v", owner, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}
	logrus.Debugf("Slack settings of %s deleted: %t", owner, deleted)
	c.JSON(http.StatusOK, gin.H{"deleted": deleted})
}

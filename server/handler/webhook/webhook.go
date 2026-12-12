package webhook

import (
	"context"
	"errors"
	db "faynoSync/mongod"
	"faynoSync/server/handler/apierr"
	"faynoSync/server/model"
	"faynoSync/server/utils"
	"faynoSync/server/webhooks"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

const (
	requestTimeout       = 30 * time.Second
	defaultDeliveryLimit = 20
	maxDeliveryLimit     = 100
)

type createRequest struct {
	AppID   string   `json:"app_id"`
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Channel string   `json:"channel"`
	Format  string   `json:"format"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled"`
}

type updateRequest struct {
	Name    *string   `json:"name"`
	URL     *string   `json:"url"`
	Channel *string   `json:"channel"`
	Format  *string   `json:"format"`
	Events  *[]string `json:"events"`
	Enabled *bool     `json:"enabled"`
}

func List(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	requester, ok := requesterFrom(c)
	if !ok {
		return
	}
	appID, err := primitive.ObjectIDFromHex(c.Query("app_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid app ID format"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	app, err := repository.GetAppByID(appID, requester, ctx)
	if err != nil {
		apierr.Respond(c, err)
		return
	}
	hooks, err := webhooks.ListWebhooks(ctx, database, appID, app.Owner)
	if err != nil {
		logrus.Debugf("Failed to list webhooks of app %s: %v", appID.Hex(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}

	views := make([]webhooks.WebhookView, 0, len(hooks))
	for _, hook := range hooks {
		views = append(views, hook.View())
	}
	c.JSON(http.StatusOK, gin.H{"webhooks": views})
}

func Create(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	requester, ok := requesterFrom(c)
	if !ok {
		return
	}
	var req createRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	appID, err := primitive.ObjectIDFromHex(req.AppID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid app ID format"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	app, err := repository.GetAppByID(appID, requester, ctx)
	if err != nil {
		apierr.Respond(c, err)
		return
	}

	name, err := webhooks.ValidateName(req.Name)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := webhooks.ValidateFormat(req.Format); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	events, err := webhooks.NormalizeEvents(req.Format, req.Events)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	url := strings.TrimSpace(req.URL)
	channel := strings.TrimSpace(req.Channel)
	enabled := req.Enabled == nil || *req.Enabled
	if req.Format == webhooks.FormatSlackBot {
		if url != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "a slack_bot webhook has no url, set channel instead"})
			return
		}
		if channel, err = webhooks.ValidateSlackChannel(channel); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		// Like on update, a disabled one can be saved before the token is.
		if enabled && !requireSlackBot(c, ctx, database, app.Owner) {
			return
		}
	} else {
		if channel != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "channel is only for slack_bot webhooks"})
			return
		}
		if err := webhooks.ValidateURL(url); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	count, err := webhooks.CountWebhooks(ctx, database, appID)
	if err != nil {
		logrus.Debugf("Failed to count webhooks of app %s: %v", appID.Hex(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}
	if count >= webhooks.MaxWebhooksPerApp {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("an app can have at most %d webhooks", webhooks.MaxWebhooksPerApp)})
		return
	}

	now := time.Now().UTC()
	hook := &webhooks.Webhook{
		ID:        primitive.NewObjectID(),
		AppID:     appID,
		Owner:     app.Owner,
		Name:      name,
		URL:       url,
		Channel:   channel,
		Format:    req.Format,
		Events:    events,
		Enabled:   enabled,
		CreatedBy: requester,
		CreatedAt: now,
		UpdatedAt: now,
	}
	var secret string
	if hook.Format == webhooks.FormatGeneric {
		secret, hook.SecretPrefix, err = webhooks.GenerateSecret()
		if err != nil {
			logrus.Debugf("Failed to generate webhook secret: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
			return
		}
		hook.Secret = secret
	}

	if err := webhooks.InsertWebhook(ctx, database, hook); err != nil {
		logrus.Debugf("Failed to create webhook for app %s: %v", appID.Hex(), err)
		if !respondSecretsError(c, err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		}
		return
	}
	logrus.Debugf("Webhook %s (%s) created for app %s by %s", hook.ID.Hex(), hook.Format, appID.Hex(), requester)

	response := gin.H{"webhook": hook.View()}
	if secret != "" {
		response["secret"] = secret
	}
	c.JSON(http.StatusCreated, response)
}

func Update(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	hook, _, _, ok := loadWebhook(c, ctx, repository, database)
	if !ok {
		return
	}
	var req updateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	set := bson.M{}
	if req.Format != nil && *req.Format != hook.Format {
		c.JSON(http.StatusBadRequest, gin.H{"error": "format cannot be changed; create a new webhook instead"})
		return
	}
	if req.Name != nil {
		name, err := webhooks.ValidateName(*req.Name)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		set["name"] = name
	}
	if req.URL != nil {
		url := strings.TrimSpace(*req.URL)
		if hook.Format == webhooks.FormatSlackBot {
			c.JSON(http.StatusBadRequest, gin.H{"error": "a slack_bot webhook has no url, set channel instead"})
			return
		}
		if err := webhooks.ValidateURL(url); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		set["url"] = url
	}
	if req.Channel != nil {
		if hook.Format != webhooks.FormatSlackBot {
			c.JSON(http.StatusBadRequest, gin.H{"error": "channel is only for slack_bot webhooks"})
			return
		}
		channel, err := webhooks.ValidateSlackChannel(*req.Channel)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		set["channel"] = channel
	}
	if req.Events != nil {
		events, err := webhooks.NormalizeEvents(hook.Format, *req.Events)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		set["events"] = events
	}
	if req.Enabled != nil {
		set["enabled"] = *req.Enabled
	}
	if len(set) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "nothing to update"})
		return
	}
	// Disabling, or editing while disabled, stays possible after the token is removed.
	enabled := hook.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if hook.Format == webhooks.FormatSlackBot && enabled && !requireSlackBot(c, ctx, database, hook.Owner) {
		return
	}

	updated, err := webhooks.UpdateWebhook(ctx, database, hook.ID, set)
	if err != nil {
		respondStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"webhook": updated.View()})
}

func Delete(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	hook, _, requester, ok := loadWebhook(c, ctx, repository, database)
	if !ok {
		return
	}
	if err := webhooks.DeleteWebhook(ctx, database, hook.ID); err != nil {
		respondStoreError(c, err)
		return
	}
	logrus.Debugf("Webhook %s of app %s deleted by %s", hook.ID.Hex(), hook.AppID.Hex(), requester)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func RotateSecret(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	hook, _, _, ok := loadWebhook(c, ctx, repository, database)
	if !ok {
		return
	}
	if hook.Format != webhooks.FormatGeneric {
		c.JSON(http.StatusBadRequest, gin.H{"error": "only generic webhooks have a signing secret"})
		return
	}
	secret, updated, err := webhooks.RotateSecret(ctx, database, hook.ID)
	if err != nil {
		respondStoreError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"webhook": updated.View(), "secret": secret})
}

func Test(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	hook, app, requester, ok := loadWebhook(c, ctx, repository, database)
	if !ok {
		return
	}
	delivery, err := webhooks.SendTest(ctx, database, hook, app.AppName, requester)
	if err != nil {
		logrus.Debugf("Failed to send test delivery of webhook %s: %v", hook.ID.Hex(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"delivery": delivery.View()})
}

func ListDeliveries(c *gin.Context, repository db.AppRepository, database *mongo.Database) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), requestTimeout)
	defer cancel()

	hook, _, _, ok := loadWebhook(c, ctx, repository, database)
	if !ok {
		return
	}
	status := c.Query("status")
	if status != "" && !webhooks.IsDeliveryStatus(status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid status"})
		return
	}
	page, err := positiveQuery(c, "page", 1)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	limit, err := positiveQuery(c, "limit", defaultDeliveryLimit)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if limit > maxDeliveryLimit {
		limit = maxDeliveryLimit
	}

	deliveries, total, err := webhooks.ListDeliveries(ctx, database, hook.ID, status, page, limit)
	if err != nil {
		logrus.Debugf("Failed to list deliveries of webhook %s: %v", hook.ID.Hex(), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return
	}
	items := make([]webhooks.DeliveryView, 0, len(deliveries))
	for _, delivery := range deliveries {
		items = append(items, delivery.View())
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "page": page, "limit": limit})
}

// requireSlackBot checks the app owner's token, which every slack_bot webhook of the app posts with.
func requireSlackBot(c *gin.Context, ctx context.Context, database *mongo.Database, owner string) bool {
	settings, err := webhooks.GetSlackSettings(ctx, database, owner)
	if errors.Is(err, webhooks.ErrSlackNotConfigured) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return false
	}
	if err != nil {
		logrus.Debugf("Failed to load Slack settings of %s: %v", owner, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return false
	}
	if _, err := settings.Token(); err != nil {
		if !respondSecretsError(c, err) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return false
	}
	return true
}

func requesterFrom(c *gin.Context) (string, bool) {
	requester, err := utils.GetUsernameFromContext(c)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return "", false
	}
	return requester, true
}

// loadWebhook answers for the app the webhook belongs to: a team user needs edit permission
// on that app, and a webhook of another tenant is reported as missing.
func loadWebhook(c *gin.Context, ctx context.Context, repository db.AppRepository, database *mongo.Database) (*webhooks.Webhook, *model.App, string, bool) {
	requester, ok := requesterFrom(c)
	if !ok {
		return nil, nil, "", false
	}
	id, err := primitive.ObjectIDFromHex(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid webhook ID format"})
		return nil, nil, "", false
	}
	hook, err := webhooks.GetWebhook(ctx, database, id)
	if err != nil {
		respondStoreError(c, err)
		return nil, nil, "", false
	}
	app, err := repository.GetAppByID(hook.AppID, requester, ctx)
	if errors.Is(err, utils.ErrAppNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": webhooks.ErrWebhookNotFound.Error()})
		return nil, nil, "", false
	}
	if err != nil {
		apierr.Respond(c, err)
		return nil, nil, "", false
	}
	if app.Owner != hook.Owner {
		c.JSON(http.StatusNotFound, gin.H{"error": webhooks.ErrWebhookNotFound.Error()})
		return nil, nil, "", false
	}
	return hook, app, requester, true
}

func respondStoreError(c *gin.Context, err error) {
	if errors.Is(err, webhooks.ErrWebhookNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	logrus.Debugf("Webhook store error: %v", err)
	if !respondSecretsError(c, err) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
	}
}

// respondSecretsError answers 503 when SECRETS_ENCRYPTION_KEY is missing or too short: the
// operator has to set it, and nothing was stored.
func respondSecretsError(c *gin.Context, err error) bool {
	if !webhooks.IsSecretsConfigError(err) {
		return false
	}
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	return true
}

func positiveQuery(c *gin.Context, name string, fallback int64) (int64, error) {
	raw := c.Query(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 1 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return value, nil
}

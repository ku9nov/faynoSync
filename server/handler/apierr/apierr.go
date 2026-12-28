package apierr

import (
	"errors"
	db "faynoSync/mongod"
	"faynoSync/server/utils"
	"net/http"

	"github.com/gin-gonic/gin"
)

// Respond answers with the status a repository error maps to, so every handler reports the same
// failure the same way: a refusal by permissions is 403, a missing app or channel 404, a download
// token asked for a public app 400, anything unexpected 500.
func Respond(c *gin.Context, err error) {
	var accessErr *db.AccessDeniedError
	switch {
	case errors.As(err, &accessErr):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, utils.ErrAppNotFound), errors.Is(err, db.ErrChannelNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, db.ErrDownloadTokenPublicApp), errors.Is(err, db.ErrDownloadTokenChannelRequired):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
	}
}

// ClientMessage returns the text of err only if it was written for the API client, otherwise fallback:
// a database or storage error names hosts, collections and indexes. The caller logs err.
func ClientMessage(err error, fallback string) string {
	var accessErr *db.AccessDeniedError
	var clientErr *db.ClientError
	switch {
	case errors.As(err, &accessErr):
		return accessErr.Message
	case errors.As(err, &clientErr):
		return clientErr.Message
	case errors.Is(err, utils.ErrAppNotFound):
		return utils.ErrAppNotFound.Error()
	default:
		return fallback
	}
}

// RespondInvalidParams answers 400 with the reason the parameters were rejected, and 500 if they could not be checked.
func RespondInvalidParams(c *gin.Context, err error) {
	if errors.Is(err, utils.ErrParamCheckFailed) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to check parameters"})
		return
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
}

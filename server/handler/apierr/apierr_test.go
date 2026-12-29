package apierr

import (
	"errors"
	"fmt"
	"testing"

	db "faynoSync/mongod"
	"faynoSync/server/utils"

	"github.com/stretchr/testify/assert"
)

func TestClientMessage(t *testing.T) {
	raw := errors.New("E11000 duplicate key error collection: faynosync.apps_meta")
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"database error":         {raw, "failed"},
		"wrapped database error": {fmt.Errorf("insert: %w", raw), "failed"},
		"client error":           {&db.ClientError{Message: "channel with this name already exists"}, "channel with this name already exists"},
		"access error":           {&db.AccessDeniedError{Message: "you don't have access to this app"}, "you don't have access to this app"},
		"app not found":          {utils.ErrAppNotFound, utils.ErrAppNotFound.Error()},
		"version in channel":     {db.ErrVersionChannelMismatch, db.ErrVersionChannelMismatch.Error()},
		"joined with a raw one":  {fmt.Errorf("%w: %w", raw, &db.ClientError{Message: "for the client"}), "for the client"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, ClientMessage(tt.err, "failed"))
		})
	}
}

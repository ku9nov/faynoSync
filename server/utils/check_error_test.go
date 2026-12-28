package utils

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// To verify: Return err as is from any of the database calls in the checks; its case fails ("client is disconnected").
func TestParamChecks_DatabaseDown_HideError(t *testing.T) {
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI("mongodb://127.0.0.1:1"))
	require.NoError(t, err)
	require.NoError(t, client.Disconnect(context.Background()))
	db := client.Database("down")
	c, _ := gin.CreateTestContext(httptest.NewRecorder())

	for name, check := range map[string]func(input string) error{
		"channel":         func(input string) error { return CheckChannels(input, "admin", db, c) },
		"platform":        func(input string) error { return CheckPlatforms(input, "admin", db, c) },
		"arch":            func(input string) error { return CheckArchs(input, "admin", db, c) },
		"latest platform": func(input string) error { _, _, err := CheckPlatformsLatest(input, "", "admin", db, c); return err },
		"latest arch":     func(input string) error { _, err := CheckArchsLatest(input, "admin", db, c); return err },
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, ErrParamCheckFailed, check(""))
			assert.Equal(t, ErrParamCheckFailed, check("stable"))
		})
	}
}

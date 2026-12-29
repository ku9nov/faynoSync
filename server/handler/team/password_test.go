package team

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"faynoSync/server/model"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
)

// bcrypt counts bytes: these 37 letters take 74.
var passwordOverLimit = strings.Repeat("я", 37)

const passwordTooLong = `{"error":"password must be at most 72 bytes"}`

// To verify: In CreateTeamUser answer 500 on bcrypt.ErrPasswordTooLong; test will fail.
func TestCreateTeamUser_PasswordOverLimit_Rejected(t *testing.T) {
	db := identityTestDB(t)
	admin, _ := identityNames(t, db)

	w := callAsAdmin(t, admin, func(c *gin.Context) { CreateTeamUser(c, db) },
		map[string]any{"username": admin + "-qa", "password": passwordOverLimit, "permissions": map[string]any{}})

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, passwordTooLong, w.Body.String())
	count, err := db.Collection("team_users").CountDocuments(context.Background(), bson.M{"owner": admin})
	require.NoError(t, err)
	assert.Zero(t, count)
}

// To verify: In UpdateTeamUser answer 500 on bcrypt.ErrPasswordTooLong; test will fail.
func TestUpdateTeamUser_PasswordOverLimit_Rejected(t *testing.T) {
	db := identityTestDB(t)
	admin, _ := identityNames(t, db)
	id, username := seedUploader(t, db, admin)

	w := callAsAdmin(t, admin, func(c *gin.Context) { UpdateTeamUser(c, db) },
		map[string]any{"id": id.Hex(), "username": username, "password": passwordOverLimit})

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, passwordTooLong, w.Body.String())
	var user model.TeamUser
	require.NoError(t, db.Collection("team_users").FindOne(context.Background(), bson.M{"_id": id}).Decode(&user))
	assert.Empty(t, user.Password, "the stored password must not change")
}

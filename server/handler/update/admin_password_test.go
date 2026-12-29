package update

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// To verify: In UpdateAdmin answer 500 on bcrypt.ErrPasswordTooLong; test will fail.
func TestUpdateAdmin_PasswordOverLimit_Rejected(t *testing.T) {
	_, db := testRepository(t)
	id := primitive.NewObjectID()
	username := "longpassword" + id.Hex()[16:]
	_, err := db.Collection("admins").InsertOne(context.Background(), bson.M{"_id": id, "username": username, "password": "old"})
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = db.Collection("admins").DeleteOne(context.Background(), bson.M{"_id": id}) })

	raw, err := json.Marshal(map[string]string{"id": id.Hex(), "username": username, "password": strings.Repeat("я", 37)})
	require.NoError(t, err)
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
	c.Set("username", username)
	UpdateAdmin(c, db)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, `{"error":"password must be at most 72 bytes"}`, w.Body.String())
	var stored struct {
		Password string `bson:"password"`
	}
	require.NoError(t, db.Collection("admins").FindOne(context.Background(), bson.M{"_id": id}).Decode(&stored))
	assert.Equal(t, "old", stored.Password)
}

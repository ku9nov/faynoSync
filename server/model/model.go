package model

import (
	"time"

	"faynoSync/server/utils/updaters/sparkle"
	"faynoSync/server/utils/updaters/velopack"

	"go.mongodb.org/mongo-driver/bson/primitive"
)

type Artifact struct {
	Link      string             `bson:"link"`
	S3Key     string             `bson:"s3_key,omitempty"`
	Platform  primitive.ObjectID `bson:"platform"`
	Arch      primitive.ObjectID `bson:"arch"`
	Package   string             `bson:"package"`
	Signature string             `bson:"signature"`
	Hashes    map[string]string  `bson:"hashes,omitempty"`
	Length    int64              `bson:"length,omitempty"`
	TufSigned bool               `bson:"tuf_signed,omitempty"`
	TufTaskID *string            `bson:"tuf_task_id,omitempty"`
	IsFeed    bool               `bson:"is_feed,omitempty"`
	// HashesVerified is true only when faynoSync itself hashed the stored bytes; TUF
	// publish re-verifies every artifact without it before signing.
	HashesVerified bool                   `bson:"hashes_verified,omitempty"`
	Velopack       *velopack.VelopackMeta `bson:"velopack,omitempty"`
	Sparkle        *sparkle.SparkleMeta   `bson:"sparkle,omitempty"`
}

type App struct {
	ID           primitive.ObjectID `bson:"_id"`
	AppName      string             `bson:"app_name"`
	Logo         string             `bson:"logo"`
	Private      bool               `bson:"private"`
	DownloadMode string             `bson:"download_mode,omitempty"`
	Tuf          bool               `bson:"tuf"`
	Reports      bool               `bson:"reports"`
	CdnEdge      bool               `bson:"cdn_edge"`
	Description  string             `bson:"description"`
	Owner        string             `bson:"owner"`
	Updated_at   primitive.DateTime `bson:"updated_at"`
}

type SpecificApp struct {
	ID             primitive.ObjectID `bson:"_id"`
	AppID          primitive.ObjectID `bson:"app_id"`
	AppName        string             `bson:"app_name,omitempty" json:"AppName,omitempty"`
	Version        string             `bson:"version"`
	ChannelID      primitive.ObjectID `bson:"channel_id"`
	Channel        string             `bson:"channel,omitempty" json:"channel,omitempty"`
	Published      bool               `bson:"published"`
	Critical       bool               `bson:"critical"`
	Intermediate   bool               `bson:"required_intermediate"`
	Artifacts      []Artifact         `bson:"artifacts"`
	Changelog      []Changelog        `bson:"changelog"`
	Updated_at     primitive.DateTime `bson:"updated_at"`
	Owner          string             `bson:"owner"`
	RolloutPercent *int               `bson:"rollout_percent,omitempty"`
	RolloutSeed    string             `bson:"rollout_seed,omitempty"`
	// Inserted is set by Upload when the call created the version rather than appending to it.
	Inserted bool `bson:"-" json:"-"`
}

// LatestDownload is the newest published version that has matching installers
// for one (platform, arch) pair.
type LatestDownload struct {
	Platform  string     `bson:"platform"`
	Arch      string     `bson:"arch"`
	Version   string     `bson:"version"`
	Artifacts []Artifact `bson:"artifacts"`
}

type SpecificArtifactsWithoutIDs struct {
	Link      string  `bson:"link" json:"link"`
	Platform  string  `bson:"platform" json:"platform"`
	Arch      string  `bson:"arch" json:"arch"`
	Package   string  `bson:"package" json:"package"`
	TufTaskID *string `bson:"tuf_task_id,omitempty"`
	TufSigned bool    `bson:"tuf_signed,omitempty"`
	IsFeed    bool    `bson:"is_feed,omitempty"`
}

type SpecificAppWithoutIDs struct {
	ID             primitive.ObjectID            `bson:"_id,omitempty" json:"ID"`
	AppName        string                        `bson:"app_name" json:"AppName"`
	Version        string                        `bson:"version" json:"Version"`
	Channel        string                        `bson:"channel" json:"Channel"`
	Published      bool                          `bson:"published" json:"Published"`
	Critical       bool                          `bson:"critical" json:"Critical"`
	Intermediate   bool                          `bson:"required_intermediate" json:"Intermediate"`
	Artifacts      []SpecificArtifactsWithoutIDs `bson:"artifacts" json:"Artifacts"`
	Changelog      []Changelog                   `bson:"changelog" json:"Changelog"`
	UpdatedAt      primitive.DateTime            `bson:"updated_at" json:"Updated_at"`
	RolloutPercent *int                          `bson:"rollout_percent,omitempty" json:"RolloutPercent,omitempty"`
}

type Channel struct {
	ID          primitive.ObjectID `bson:"_id"`
	ChannelName string             `bson:"channel_name"`
	Owner       string             `bson:"owner"`
	Updated_at  primitive.DateTime `bson:"updated_at"`
}

type Platform struct {
	ID           primitive.ObjectID `bson:"_id"`
	PlatformName string             `bson:"platform_name"`
	Updaters     []Updater          `bson:"updaters"`
	Owner        string             `bson:"owner"`
	Updated_at   primitive.DateTime `bson:"updated_at"`
}

type Arch struct {
	ID         primitive.ObjectID `bson:"_id"`
	ArchID     string             `bson:"arch_id"`
	Owner      string             `bson:"owner"`
	Updated_at primitive.DateTime `bson:"updated_at"`
}

type Changelog struct {
	Version string `bson:"version"`
	Changes string `bson:"changes"`
	Date    string `bson:"date"`
}

type Credentials struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	SecretKey string `json:"api_key"`
}

type UpRequest struct {
	Id                string   `json:"id"`
	AppName           string   `json:"app_name"`
	Version           string   `json:"version"`
	Channel           string   `json:"channel"`
	Publish           bool     `json:"publish"`
	Critical          bool     `json:"critical"`
	Intermediate      bool     `json:"intermediate"`
	Platform          string   `json:"platform"`
	Arch              string   `json:"arch"`
	Changelog         string   `json:"changelog"`
	ArtifactsToDelete []string `json:"artifacts_to_delete"`
	Updater           string   `json:"updater"`
	Signature         string   `json:"signature"`
	Rollout           *int     `json:"rollout"`
}

type PaginatedResponse struct {
	Items []*SpecificAppWithoutIDs `json:"items"`
	Total int64                    `json:"total"`
	Page  int64                    `json:"page"`
	Limit int64                    `json:"limit"`
}

type TeamUser struct {
	ID          primitive.ObjectID `bson:"_id"`
	Username    string             `bson:"username"`
	Password    string             `bson:"password"`
	Owner       string             `bson:"owner"`
	Permissions Permissions        `bson:"permissions"`
	Updated_at  primitive.DateTime `bson:"updated_at"`
}

type APIToken struct {
	ID          primitive.ObjectID `bson:"_id"`
	Name        string             `bson:"name"`
	TokenHash   string             `bson:"token_hash"`
	TokenPrefix string             `bson:"token_prefix"`
	Owner       string             `bson:"owner"`
	AllowedApps []string           `bson:"allowed_apps,omitempty"`
	ExpiresAt   *time.Time         `bson:"expires_at,omitempty"`
	CreatedAt   time.Time          `bson:"created_at"`
	LastUsedAt  *time.Time         `bson:"last_used_at,omitempty"`
}

type CreateAPITokenRequest struct {
	Name        string     `json:"name" binding:"required"`
	AllowedApps []string   `json:"allowed_apps" binding:"required,min=1"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

type DeleteAPITokenRequest struct {
	TokenID string `json:"id" binding:"required"`
}

type APITokenResponse struct {
	ID          primitive.ObjectID `json:"id"`
	Name        string             `json:"name"`
	TokenPrefix string             `json:"token_prefix"`
	AllowedApps []string           `json:"allowed_apps"`
	ExpiresAt   *time.Time         `json:"expires_at,omitempty"`
	CreatedAt   time.Time          `json:"created_at"`
	LastUsedAt  *time.Time         `json:"last_used_at,omitempty"`
}

type ReportKey struct {
	ID        primitive.ObjectID `bson:"_id"`
	AppID     primitive.ObjectID `bson:"app_id"`
	Owner     string             `bson:"owner"`
	KeyValue  string             `bson:"key_value"`
	CreatedAt primitive.DateTime `bson:"created_at"`
	UpdatedAt primitive.DateTime `bson:"updated_at"`
}

type ReportKeyListItem struct {
	ID        primitive.ObjectID `bson:"_id" json:"id"`
	AppID     primitive.ObjectID `bson:"app_id" json:"app_id"`
	AppName   string             `bson:"app_name" json:"app_name"`
	KeyValue  string             `bson:"key_value" json:"key_value"`
	UpdatedAt primitive.DateTime `bson:"updated_at" json:"updated_at"`
}

type RegenerateReportKeyRequest struct {
	AppID string `json:"app_id" binding:"required"`
}

type DownloadTokenListItem struct {
	ID          primitive.ObjectID `bson:"_id" json:"id"`
	AppID       primitive.ObjectID `bson:"app_id" json:"app_id"`
	AppName     string             `bson:"app_name" json:"app_name"`
	ChannelID   primitive.ObjectID `bson:"channel_id" json:"channel_id"`
	ChannelName string             `bson:"channel_name,omitempty" json:"channel_name,omitempty"`
	TokenPrefix string             `bson:"token_prefix" json:"token_prefix"`
	UpdatedAt   primitive.DateTime `bson:"updated_at" json:"updated_at"`
}

type RegenerateDownloadTokenRequest struct {
	AppID     string `json:"app_id" binding:"required"`
	ChannelID string `json:"channel_id"`
}

// PrivateArtifact is what /download needs to decide on access to a private-bucket object.
// AppAccess is the policy a read path needs before it serves anything about an app.
type AppAccess struct {
	AppID        primitive.ObjectID `bson:"_id"`
	ChannelID    primitive.ObjectID `bson:"-"`
	Owner        string             `bson:"-"`
	Private      bool               `bson:"private"`
	CdnEdge      bool               `bson:"cdn_edge"`
	DownloadMode string             `bson:"download_mode"`
}

type PrivateArtifact struct {
	AppID        primitive.ObjectID `bson:"app_id"`
	ChannelID    primitive.ObjectID `bson:"channel_id"`
	Owner        string             `bson:"owner"`
	DownloadMode string             `bson:"download_mode"`
}

type Permissions struct {
	Apps struct {
		Create   bool     `bson:"create"`
		Delete   bool     `bson:"delete"`
		Edit     bool     `bson:"edit"`
		Download bool     `bson:"download"`
		Upload   bool     `bson:"upload"`
		Allowed  []string `bson:"allowed,omitempty"` // List of app IDs this user can access
	} `bson:"apps"`
	Channels struct {
		Create  bool     `bson:"create"`
		Delete  bool     `bson:"delete"`
		Edit    bool     `bson:"edit"`
		Allowed []string `bson:"allowed,omitempty"` // List of channel IDs this user can access
	} `bson:"channels"`
	Platforms struct {
		Create  bool     `bson:"create"`
		Delete  bool     `bson:"delete"`
		Edit    bool     `bson:"edit"`
		Allowed []string `bson:"allowed,omitempty"` // List of platform IDs this user can access
	} `bson:"platforms"`
	Archs struct {
		Create  bool     `bson:"create"`
		Delete  bool     `bson:"delete"`
		Edit    bool     `bson:"edit"`
		Allowed []string `bson:"allowed,omitempty"` // List of arch IDs this user can access
	} `bson:"archs"`
}

type Updater struct {
	Type    string `bson:"type" json:"type"`
	Default bool   `bson:"default" json:"default"`
}

// Create request structures
type CreateChannelRequest struct {
	ChannelName string `json:"channel" binding:"required"`
}

type CreatePlatformRequest struct {
	PlatformName string    `json:"platform" binding:"required"`
	Updaters     []Updater `json:"updaters,omitempty"`
}

type CreateArchRequest struct {
	ArchID string `json:"arch" binding:"required"`
}

// Update request structures
type UpdateChannelRequest struct {
	ID          string `json:"id" binding:"required"`
	ChannelName string `json:"channel" binding:"required"`
}

type UpdatePlatformRequest struct {
	ID           string    `json:"id" binding:"required"`
	PlatformName string    `json:"platform" binding:"required"`
	Updaters     []Updater `json:"updaters" binding:"required"`
}

type UpdateArchRequest struct {
	ID     string `json:"id" binding:"required"`
	ArchID string `json:"arch" binding:"required"`
}

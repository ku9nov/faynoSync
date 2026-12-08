package webhooks

import (
	"slices"
	"strings"
	"time"

	"faynoSync/server/model"
)

const PayloadVersion = 1

const (
	EventVersionUploaded     = "version.uploaded"
	EventVersionPublished    = "version.published"
	EventVersionUnpublished  = "version.unpublished"
	EventVersionDeleted      = "version.deleted"
	EventReportGroupCreated  = "report_group.created"
	EventReportGroupReopened = "report_group.reopened"
	EventTufPublishFailed    = "tuf.publish.failed"
	EventTufBumpFailed       = "tuf.bump.failed"
	// EventPing is sent only by the test endpoint and cannot be subscribed to.
	EventPing = "ping"
	// EventVersionUpdated cannot be subscribed to either: it only edits the card a Discord or
	// Slack bot webhook already shows for a version, after a change its own events do not cover.
	EventVersionUpdated = "version.updated"
)

var SubscribableEvents = []string{
	EventVersionUploaded,
	EventVersionPublished,
	EventVersionUnpublished,
	EventVersionDeleted,
	EventReportGroupCreated,
	EventReportGroupReopened,
	EventTufPublishFailed,
	EventTufBumpFailed,
}

var versionEvents = []string{EventVersionUploaded, EventVersionPublished, EventVersionUnpublished, EventVersionDeleted}

func IsSubscribableEvent(event string) bool {
	return slices.Contains(SubscribableEvents, event)
}

func isVersionEvent(event string) bool {
	return event == EventVersionUpdated || slices.Contains(versionEvents, event)
}

type Envelope struct {
	PayloadVersion int       `json:"payload_version"`
	DeliveryID     string    `json:"delivery_id"`
	Event          string    `json:"event"`
	OccurredAt     time.Time `json:"occurred_at"`
	App            AppRef    `json:"app"`
	Actor          *string   `json:"actor"`
	Data           any       `json:"data"`
}

type AppRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type VersionData struct {
	Version VersionPayload `json:"version"`
}

type VersionPayload struct {
	ID             string            `json:"id"`
	Version        string            `json:"version"`
	Channel        string            `json:"channel"`
	Published      bool              `json:"published"`
	Critical       bool              `json:"critical"`
	Intermediate   bool              `json:"intermediate"`
	RolloutPercent int               `json:"rollout_percent"`
	Changelog      string            `json:"changelog"`
	Artifacts      []ArtifactPayload `json:"artifacts"`
}

type ArtifactPayload struct {
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
	Package  string `json:"package"`
	Link     string `json:"link"`
}

type ReportGroupData struct {
	ReportGroup ReportGroupPayload `json:"report_group"`
}

type ReportGroupPayload struct {
	GroupHash   string                  `json:"group_hash"`
	Status      string                  `json:"status"`
	Event       model.ReportEvent       `json:"event"`
	Application ReportApplicationFields `json:"application"`
	System      model.ReportSystem      `json:"system"`
	Count       int64                   `json:"count"`
	FirstSeen   time.Time               `json:"first_seen"`
	LastSeen    time.Time               `json:"last_seen"`
}

type ReportApplicationFields struct {
	Version string `json:"version"`
	Channel string `json:"channel"`
}

type TufPublishFailedData struct {
	TaskID    string   `json:"task_id"`
	Task      string   `json:"task"`
	Version   string   `json:"version"`
	Artifacts []string `json:"artifacts"`
	Error     string   `json:"error"`
}

const (
	BumpStageResign           = "resign"
	BumpStageReadExpiry       = "read_expiry"
	BumpStageBootstrapMissing = "bootstrap_missing"
)

type TufBumpFailedData struct {
	Stage     string     `json:"stage"`
	Roles     []string   `json:"roles"`
	Error     string     `json:"error"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type PingData struct {
	Message string `json:"message"`
}

const maxErrorLength = 1000

func TruncateError(message string) string {
	return truncate(message, maxErrorLength)
}

func VersionPayloadFrom(version *model.SpecificAppWithoutIDs) VersionPayload {
	rollout := 100
	if version.RolloutPercent != nil {
		rollout = *version.RolloutPercent
	}

	var changes []string
	for _, entry := range version.Changelog {
		if text := strings.TrimSpace(entry.Changes); text != "" {
			changes = append(changes, text)
		}
	}

	artifacts := make([]ArtifactPayload, 0, len(version.Artifacts))
	for _, artifact := range version.Artifacts {
		if artifact.Link == "" {
			continue
		}
		artifacts = append(artifacts, ArtifactPayload{
			Platform: artifact.Platform,
			Arch:     artifact.Arch,
			Package:  artifact.Package,
			Link:     artifact.Link,
		})
	}

	return VersionPayload{
		ID:             version.ID.Hex(),
		Version:        version.Version,
		Channel:        version.Channel,
		Published:      version.Published,
		Critical:       version.Critical,
		Intermediate:   version.Intermediate,
		RolloutPercent: rollout,
		Changelog:      strings.Join(changes, "\n"),
		Artifacts:      artifacts,
	}
}

// VersionEventData describes the version for a publish transition. The version is read
// after the request returns, so a quick later change must not contradict the event.
func VersionEventData(version *model.SpecificAppWithoutIDs, event string) VersionData {
	payload := VersionPayloadFrom(version)
	switch event {
	case EventVersionPublished:
		payload.Published = true
	case EventVersionUnpublished:
		payload.Published = false
	}
	return VersionData{Version: payload}
}

func ReportGroupPayloadFrom(group *model.ReportGroup) ReportGroupPayload {
	return ReportGroupPayload{
		GroupHash:   group.GroupHash,
		Status:      group.Status,
		Event:       group.Event,
		Application: ReportApplicationFields{Version: group.Application.Version, Channel: group.Application.Channel},
		System:      group.System,
		Count:       group.Stats.Count,
		FirstSeen:   group.Stats.FirstSeen.Time().UTC(),
		LastSeen:    group.Stats.LastSeen.Time().UTC(),
	}
}

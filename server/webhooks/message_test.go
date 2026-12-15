package webhooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"faynoSync/server/model"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

func miniRedis(t *testing.T) *redis.Client {
	t.Helper()
	client := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return client
}

type fakeVersions struct {
	mu       sync.Mutex
	versions map[primitive.ObjectID]*model.SpecificAppWithoutIDs
	err      error
}

func (f *fakeVersions) FetchAppByID(id primitive.ObjectID, _ context.Context) ([]*model.SpecificAppWithoutIDs, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	if version, ok := f.versions[id]; ok {
		copied := *version
		return []*model.SpecificAppWithoutIDs{&copied}, nil
	}
	return nil, nil
}

func (f *fakeVersions) set(version *model.SpecificAppWithoutIDs) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.versions[version.ID] = version
}

func storedVersion(id primitive.ObjectID, published bool, files ...string) *model.SpecificAppWithoutIDs {
	version := &model.SpecificAppWithoutIDs{ID: id, AppName: "myapp", Version: "1.2.0", Channel: "stable", Published: published}
	for _, file := range files {
		version.Artifacts = append(version.Artifacts, model.SpecificArtifactsWithoutIDs{
			Link: "https://cdn.example.com/myapp/" + file, Platform: "windows", Arch: "amd64", Package: file[strings.LastIndex(file, "."):],
		})
	}
	return version
}

func versionDelivery(t *testing.T, hook *Webhook, event string, version *model.SpecificAppWithoutIDs) *Delivery {
	t.Helper()
	actor := "alice"
	return &Delivery{
		ID: primitive.NewObjectID(), WebhookID: hook.ID, Event: event,
		Payload: envelopeJSON(t, event, &actor, VersionData{Version: VersionPayloadFrom(version)}),
	}
}

func artifacts(links ...string) []ArtifactPayload {
	out := make([]ArtifactPayload, 0, len(links))
	for _, link := range links {
		out = append(out, ArtifactPayload{Platform: "windows", Arch: "amd64", Package: ".exe", Link: link})
	}
	return out
}

// To verify: drop discordURLEscape or discordMarkdown in discordArtifactLines; the link or
// the label below breaks out of the markdown link.
func TestRenderDiscordArtifactLinks(t *testing.T) {
	msg := message{linkFiles: true, artifacts: []ArtifactPayload{
		{Platform: "win_*[x]", Arch: "amd64", Package: ".exe", Link: "https://cdn.example.com/a (1)<b>.exe?x=1&y=2"},
		{Platform: "mac", Arch: "arm64", Package: ".dmg", Link: "javascript:alert(1)"},
		{Platform: "linux", Arch: "amd64", Package: ".deb", Link: "ftp://cdn.example.com/a.deb"},
	}}
	assert.Equal(t, []string{
		`[win\_\*\[x\]/amd64 .exe](https://cdn.example.com/a%20%281%29%3Cb%3E.exe?x=1&y=2)`,
		"mac/arm64 .dmg",
		"linux/amd64 .deb",
	}, discordArtifactLines(msg))

	msg.linkFiles = false
	assert.Equal(t, `win\_\*\[x\]/amd64 .exe`, discordArtifactLines(msg)[0], "no links to deleted files")
}

// To verify: drop slackURLEscape in slackArtifactLines; & and | reach Slack raw.
func TestRenderSlackArtifactLinks(t *testing.T) {
	msg := message{linkFiles: true, artifacts: []ArtifactPayload{
		{Platform: "<!channel>", Arch: "amd64", Package: ".exe", Link: "https://cdn.example.com/a b|c<d>.exe?x=1&y=2"},
		{Platform: "mac", Arch: "arm64", Package: ".dmg", Link: "file:///etc/passwd"},
	}}
	assert.Equal(t, []string{
		"<https://cdn.example.com/a%20b%7Cc%3Cd%3E.exe?x=1&amp;y=2|&lt;!channel&gt;/amd64 .exe>",
		"mac/arm64 .dmg",
	}, slackArtifactLines(msg))
}

func TestRenderArtifactsInMessages(t *testing.T) {
	payload := envelopeJSON(t, EventVersionPublished, nil, VersionData{Version: VersionPayload{
		Version: "1.0.0", Published: true, RolloutPercent: 100, Artifacts: artifacts("https://cdn.example.com/a.exe"),
	}})

	body, err := renderBody(FormatDiscord, payload)
	require.NoError(t, err)
	var discord discordPayload
	require.NoError(t, json.Unmarshal(body, &discord))
	fields := discord.Embeds[0].Fields
	last := fields[len(fields)-1]
	assert.Equal(t, discordField{Name: "Artifacts", Value: "[windows/amd64 .exe](https://cdn.example.com/a.exe)"}, last)

	body, err = renderBody(FormatSlack, payload)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"text":"*Artifacts*\n• <https://cdn.example.com/a.exe|windows/amd64 .exe>"`)

	deleted := envelopeJSON(t, EventVersionDeleted, nil, VersionData{Version: VersionPayload{
		Version: "1.0.0", Artifacts: artifacts("https://cdn.example.com/a.exe"),
	}})
	body, err = renderBody(FormatSlack, deleted)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "https://cdn.example.com", "the files of a deleted version are gone")
	assert.Contains(t, string(body), "windows/amd64 .exe")
}

// To verify: drop the divider, put the colon back after field names or leave slackDate out of
// the footer in slackMessage; the expected blocks below differ.
func TestRenderSlackLayout(t *testing.T) {
	at := time.Date(2026, 12, 7, 15, 4, 5, 0, time.UTC)
	card := versionCard(storedEnvelope{Event: EventVersionPublished, App: AppRef{Name: "myapp"}, OccurredAt: at, Actor: ptr("alice")},
		VersionPayload{Version: "1.4.0", Channel: "stable", Published: true, RolloutPercent: 100, Changelog: "Faster startup", Artifacts: artifacts("https://cdn.example.com/a.exe")}, false)
	body, err := marshalJSON(slackMessage(card))
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"text": "myapp 1.4.0 (stable)",
		"blocks": [
			{"type": "header", "text": {"type": "plain_text", "text": "myapp 1.4.0 (stable)", "emoji": false}},
			{"type": "section", "fields": [{"type": "mrkdwn", "text": "*Published*\nyes"}, {"type": "mrkdwn", "text": "*Critical*\nno"}]},
			{"type": "divider"},
			{"type": "section", "text": {"type": "mrkdwn", "text": "*Artifacts*\n• <https://cdn.example.com/a.exe|windows/amd64 .exe>"}},
			{"type": "section", "text": {"type": "mrkdwn", "text": "*Changelog*\nFaster startup"}},
			{"type": "context", "elements": [{"type": "mrkdwn", "text": "version.published · by alice · <!date^1796655845^{date_short_pretty} at {time}|2026-12-07 15:04 UTC>"}]}
		]
	}`, string(body))

	failed := envelopeJSON(t, EventTufPublishFailed, nil, TufPublishFailedData{Task: "publish", Version: "1.0.0", Error: "boom"})
	body, err = renderBody(FormatSlack, failed)
	require.NoError(t, err)
	assert.Contains(t, string(body), `"text":"*Error*\n`+"```"+`\nboom\n`+"```"+`"`)

	ping := slackMessage(message{title: "myapp: test delivery", description: "This is a test delivery from faynoSync.", footer: "ping"})
	var types []string
	for _, block := range ping.Blocks {
		types = append(types, block["type"].(string))
	}
	assert.Equal(t, []string{"header", "section", "context"}, types, "no divider without fields")
	assert.Equal(t, "ping", ping.Blocks[2]["elements"].([]map[string]any)[0]["text"], "no date without a time")
}

// To verify: let fitLines cut the last line to the budget; a line ends up without its ")".
func TestFitLinesNeverCutsALine(t *testing.T) {
	assert.Equal(t, "", fitLines(nil, 100, 10))
	assert.Equal(t, "a\nb", fitLines([]string{"a", "b"}, 100, 10))

	many := make([]string, 25)
	for i := range many {
		many[i] = fmt.Sprintf("line-%02d", i)
	}
	got := fitLines(many, 1000, maxArtifactLines)
	lines := strings.Split(got, "\n")
	require.Len(t, lines, maxArtifactLines+1)
	assert.Equal(t, "line-09", lines[maxArtifactLines-1])
	assert.Equal(t, "+15 more", lines[maxArtifactLines])

	long := []string{strings.Repeat("x", 40), strings.Repeat("y", 40), strings.Repeat("z", 40)}
	got = fitLines(long, 85, 10)
	assert.Equal(t, strings.Repeat("x", 40)+"\n+2 more", got)
	got = fitLines(long, 95, 10)
	assert.Equal(t, strings.Repeat("x", 40)+"\n"+strings.Repeat("y", 40)+"\n+1 more", got)
	assert.LessOrEqual(t, len(got), 95)

	got = fitLines([]string{strings.Repeat("x", 200)}, 100, 10)
	assert.Equal(t, "+1 more", got, "a line longer than the budget is counted, never cut")

	for limit := 20; limit < 200; limit += 7 {
		got := fitLines(many, limit, maxArtifactLines)
		assert.LessOrEqual(t, len([]rune(got)), limit, "limit %d", limit)
		for _, line := range strings.Split(got, "\n") {
			assert.True(t, strings.HasPrefix(line, "line-") && len(line) == 7 || strings.HasSuffix(line, " more"), line)
		}
	}
}

func TestRenderManyArtifactsStayWithinLimits(t *testing.T) {
	var links []string
	for i := 0; i < 40; i++ {
		links = append(links, fmt.Sprintf("https://cdn.example.com/%s/file-%d.exe", strings.Repeat("d", 120), i))
	}
	msg := versionCard(storedEnvelope{Event: EventVersionUploaded, App: AppRef{Name: "myapp"}}, VersionPayload{Version: "1.0.0", RolloutPercent: 100, Artifacts: artifacts(links...)}, false)

	embed := discordMessage(msg).Embeds[0]
	value := embed.Fields[len(embed.Fields)-1].Value
	assert.LessOrEqual(t, len([]rune(value)), maxFieldValue)
	assert.Regexp(t, `\n\+\d+ more$`, value)

	for _, block := range slackMessage(msg).Blocks {
		if text, ok := block["text"].(map[string]any); ok && strings.HasPrefix(text["text"].(string), slackArtifactsHeading) {
			assert.LessOrEqual(t, len([]rune(text["text"].(string))), slackSectionLimit)
			assert.Regexp(t, `\n\+\d+ more$`, text["text"])
			return
		}
	}
	t.Fatal("no artifacts section")
}

func TestVersionCard(t *testing.T) {
	actor := "alice"
	envelope := storedEnvelope{Event: EventVersionUploaded, App: AppRef{Name: "myapp"}, Actor: &actor}
	version := VersionPayload{Version: "1.2.0", Channel: "stable", RolloutPercent: 30, Changelog: "Fixes", Artifacts: artifacts("https://cdn.example.com/a.exe")}

	card := versionCard(envelope, version, false)
	assert.Equal(t, "myapp 1.2.0 (stable)", card.title)
	assert.Equal(t, "Fixes", card.description)
	assert.Equal(t, colorGray, card.color)
	assert.Equal(t, "version.uploaded · by alice", card.footer)
	assert.True(t, card.linkFiles)
	assert.Equal(t, []messageField{
		{name: "Published", value: "no", inline: true},
		{name: "Critical", value: "no", inline: true},
		{name: "Rollout", value: "30%", inline: true},
	}, card.fields)

	version.Published, version.RolloutPercent, version.Channel = true, 100, ""
	card = versionCard(envelope, version, false)
	assert.Equal(t, "myapp 1.2.0", card.title)
	assert.Equal(t, colorGreen, card.color)
	assert.Len(t, card.fields, 2)

	envelope.Event, envelope.source = EventVersionUpdated, EventVersionDeleted
	card = versionCard(envelope, version, true)
	assert.Equal(t, "myapp 1.2.0 deleted", card.title)
	assert.Equal(t, colorOrange, card.color)
	assert.Equal(t, "version.deleted · by alice", card.footer, "a refresh sent by the deletion names who deleted it")
	assert.False(t, card.linkFiles)

	envelope.OccurredAt = time.Date(2026, 12, 7, 15, 4, 5, 0, time.UTC)
	for _, source := range []string{"", EventVersionPublished} {
		envelope.source = source
		card = versionCard(envelope, version, true)
		assert.Equal(t, "myapp 1.2.0 deleted", card.title)
		assert.Equal(t, "version.deleted", card.footer, "an update found gone on delivery did not delete it")
		assert.True(t, card.timestamp.IsZero())
	}

	envelope.Event, envelope.source = EventVersionPublished, ""
	card = versionCard(envelope, version, true)
	assert.Equal(t, "myapp 1.2.0 deleted", card.title)
	assert.Equal(t, "version.deleted", card.footer, "whoever published it did not delete it")
	assert.True(t, card.timestamp.IsZero())
}

type fakeMessenger struct {
	mu      sync.Mutex
	posts   int
	updates int
	gone    bool
	postErr error
	onPost  func()
	shown   string
}

func (f *fakeMessenger) statusCode() int { return 0 }

func (f *fakeMessenger) complete(state messageState) bool { return state.MessageID != "" }

func (f *fakeMessenger) post(_ context.Context, msg message) (messageState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.postErr != nil {
		return messageState{}, f.postErr
	}
	f.posts++
	f.shown = msg.title
	if f.onPost != nil {
		f.onPost()
	}
	// Slow enough that concurrent deliveries pile up on the lock.
	time.Sleep(20 * time.Millisecond)
	return messageState{MessageID: fmt.Sprintf("%d", f.posts)}, nil
}

func (f *fakeMessenger) update(_ context.Context, _ messageState, msg message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gone {
		f.gone = false
		return errMessageGone
	}
	f.updates++
	f.shown = msg.title
	return nil
}

func static(msg message) renderFunc {
	return func(context.Context) (message, error) { return msg, nil }
}

// To verify: post without taking the SETNX lock in upsertMessage; several messages are posted.
func TestUpsertMessagePostsOnceForConcurrentDeliveries(t *testing.T) {
	rdb := miniRedis(t)
	m := &fakeMessenger{}
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, upsertMessage(context.Background(), rdb, m, key, static(message{}), time.Hour))
		}()
	}
	wg.Wait()

	assert.Equal(t, 1, m.posts)
	assert.Equal(t, 7, m.updates)
	ttl, err := rdb.TTL(context.Background(), key).Result()
	require.NoError(t, err)
	assert.Greater(t, ttl, 59*time.Minute)
	exists, err := rdb.Exists(context.Background(), key+":lock").Result()
	require.NoError(t, err)
	assert.Zero(t, exists, "the lock is released")
}

// To verify: render before taking the lock in upsertMessage; the slow first edit lands last
// and the message shows the older state.
func TestUpsertMessageEditsInTheOrderTheyRead(t *testing.T) {
	rdb := miniRedis(t)
	ctx := context.Background()
	m := &fakeMessenger{}
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())
	require.NoError(t, upsertMessage(ctx, rdb, m, key, static(message{title: "v0"}), time.Hour))

	var stored atomic.Int32
	stored.Store(1)
	read := func() string { return fmt.Sprintf("v%d", stored.Load()) }
	reading := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- upsertMessage(ctx, rdb, m, key, func(context.Context) (message, error) {
			msg := message{title: read()}
			close(reading)
			time.Sleep(100 * time.Millisecond)
			return msg, nil
		}, time.Hour)
	}()
	<-reading
	stored.Store(2)
	require.NoError(t, upsertMessage(ctx, rdb, m, key, func(context.Context) (message, error) {
		return message{title: read()}, nil
	}, time.Hour))
	require.NoError(t, <-done)

	assert.Equal(t, "v2", m.shown)
}

// To verify: release the lock with a plain DEL; a holder past its TTL removes the lock of the
// delivery that took it over, and a third one can post a second message.
func TestMessageLockReleasesOnlyItsOwn(t *testing.T) {
	rdb := miniRedis(t)
	ctx := context.Background()
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())

	require.NoError(t, withMessageLock(ctx, rdb, key, func() error {
		return rdb.Set(ctx, key+":lock", "next holder", messageLockTTL).Err()
	}))
	value, err := rdb.Get(ctx, key+":lock").Result()
	require.NoError(t, err)
	assert.Equal(t, "next holder", value)

	require.NoError(t, rdb.Del(ctx, key+":lock").Err())
	require.NoError(t, withMessageLock(ctx, rdb, key, func() error { return nil }))
	exists, _ := rdb.Exists(ctx, key+":lock").Result()
	assert.Zero(t, exists, "its own lock is released")
}

// To verify: compare state.Target with the channel only in post; after a channel change the
// card keeps being edited in the old channel.
func TestSlackBotMovedChannelPostsAnew(t *testing.T) {
	m := &slackBotMessenger{channel: "#releases"}
	err := m.update(context.Background(), messageState{Channel: "C1", TS: "1.2", Target: "#general"}, message{})
	assert.ErrorIs(t, err, errMessageGone)
}

func TestUpsertMessageDoesNotSaveStateWhenPostFails(t *testing.T) {
	rdb := miniRedis(t)
	m := &fakeMessenger{postErr: errors.New("boom")}
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())

	require.EqualError(t, upsertMessage(context.Background(), rdb, m, key, static(message{}), time.Hour), "boom")
	exists, _ := hasMessageState(context.Background(), rdb, key)
	assert.False(t, exists)
}

// To verify: return the Set error from upsertMessage as it is; the delivery is retried and
// posts a second message.
func TestUpsertMessageDoesNotRetryAPostWhoseStateWasNotSaved(t *testing.T) {
	rdb := miniRedis(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := &fakeMessenger{onPost: cancel}
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())

	err := upsertMessage(ctx, rdb, m, key, static(message{}), time.Hour)
	require.Error(t, err)
	result := messageResult(time.Now(), 0, err)
	assert.False(t, result.retryable, "the message is already posted")
	assert.Contains(t, result.log.Error, "message posted")
	assert.Equal(t, 1, m.posts)
}

// To verify: return the decode error from getMessageState instead of resetting; the broken
// state blocks every later delivery.
func TestGetMessageStateResetsInvalidState(t *testing.T) {
	rdb := miniRedis(t)
	ctx := context.Background()
	m := &fakeMessenger{}

	for name, payload := range map[string]string{"not json": "{", "incomplete": `{"channel":"C1"}`} {
		t.Run(name, func(t *testing.T) {
			key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())
			require.NoError(t, rdb.Set(ctx, key, payload, time.Hour).Err())

			_, err := getMessageState(ctx, rdb, key, m)
			assert.Equal(t, redis.Nil, err)
			exists, _ := hasMessageState(ctx, rdb, key)
			assert.False(t, exists, "the invalid state is deleted")

			require.NoError(t, upsertMessage(ctx, rdb, m, key, static(message{}), time.Hour))
			exists, _ = hasMessageState(ctx, rdb, key)
			assert.True(t, exists, "a new message replaces it")
		})
	}
}

// To verify: return errMessageGone from upsertMessage instead of dropping the state; the
// delivery fails forever once someone deletes the message.
func TestUpsertMessageRepostsWhenTheMessageIsGone(t *testing.T) {
	rdb := miniRedis(t)
	ctx := context.Background()
	m := &fakeMessenger{}
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())

	require.NoError(t, upsertMessage(ctx, rdb, m, key, static(message{}), time.Hour))
	m.gone = true
	require.NoError(t, upsertMessage(ctx, rdb, m, key, static(message{}), time.Hour))

	assert.Equal(t, 2, m.posts)
	state, err := getMessageState(ctx, rdb, key, m)
	require.NoError(t, err)
	assert.Equal(t, "2", state.MessageID)
}

// To verify: check for the state before taking the lock in updateMessageIfExists; the refresh
// that arrives while the first post is on its way edits nothing.
func TestUpdateMessageIfExistsWaitsForAPostInFlight(t *testing.T) {
	rdb := miniRedis(t)
	ctx := context.Background()
	m := &fakeMessenger{}
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())

	posting := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- upsertMessage(ctx, rdb, m, key, func(context.Context) (message, error) {
			close(posting)
			time.Sleep(50 * time.Millisecond)
			return message{title: "published"}, nil
		}, time.Hour)
	}()
	<-posting
	require.NoError(t, updateMessageIfExists(ctx, rdb, m, key, static(message{title: "unpublished"})))
	require.NoError(t, <-done)

	assert.Equal(t, 1, m.posts)
	assert.Equal(t, 1, m.updates)
	assert.Equal(t, "unpublished", m.shown)
}

func TestUpdateMessageIfExists(t *testing.T) {
	rdb := miniRedis(t)
	ctx := context.Background()
	m := &fakeMessenger{}
	key := buildMessageStateKey(primitive.NewObjectID(), primitive.NewObjectID())

	require.NoError(t, updateMessageIfExists(ctx, rdb, m, key, static(message{})))
	assert.Zero(t, m.posts+m.updates, "no card, nothing to refresh")

	require.NoError(t, upsertMessage(ctx, rdb, m, key, static(message{}), time.Hour))
	require.NoError(t, updateMessageIfExists(ctx, rdb, m, key, static(message{})))
	assert.Equal(t, 1, m.updates)

	m.gone = true
	require.NoError(t, updateMessageIfExists(ctx, rdb, m, key, static(message{})))
	assert.Equal(t, 1, m.posts, "a refresh does not bring back a deleted message")
	exists, _ := hasMessageState(ctx, rdb, key)
	assert.False(t, exists)
}

func TestMessageTTL(t *testing.T) {
	prev := viper.GetString(envMessageTTL)
	t.Cleanup(func() { viper.Set(envMessageTTL, prev) })

	viper.Set(envMessageTTL, "")
	assert.Equal(t, defaultMessageTTL, getMessageTTL())
	viper.Set(envMessageTTL, "90m")
	assert.Equal(t, 90*time.Minute, getMessageTTL())
	viper.Set(envMessageTTL, "not-a-duration")
	assert.Equal(t, defaultMessageTTL, getMessageTTL())
	viper.Set(envMessageTTL, "-1h")
	assert.Equal(t, defaultMessageTTL, getMessageTTL())
}

func TestDiscordTarget(t *testing.T) {
	target, err := discordTarget("https://discord.com/api/webhooks/1/tok?thread_id=5", "", true)
	require.NoError(t, err)
	assert.Equal(t, "https://discord.com/api/webhooks/1/tok?thread_id=5&wait=true", target)

	target, err = discordTarget("https://discord.com/api/webhooks/1/tok/?thread_id=5", "77", false)
	require.NoError(t, err)
	assert.Equal(t, "https://discord.com/api/webhooks/1/tok/messages/77?thread_id=5", target)

	assert.Equal(t, "discord.com/api/webhooks/1?thread_id=5", discordWebhookOf("https://Discord.com/api/webhooks/1/tok/?thread_id=5"))
	assert.Equal(t, discordWebhookOf("https://discord.com/api/webhooks/1/tok"), discordWebhookOf("https://discord.com/api/webhooks/1/new-token"), "a new token is the same webhook")

	assert.True(t, isSnowflake("1234567890123456789"))
	for _, id := range []string{"", "12a", "../1", strings.Repeat("1", 21)} {
		assert.False(t, isSnowflake(id), id)
	}
}

type recordedRequest struct {
	method string
	path   string
	query  url.Values
	body   []byte
}

// discordServer answers like Discord: a POST with wait=true returns the message, a PATCH of
// an unknown message 404.
func discordServer(t *testing.T) (*httptest.Server, func() []recordedRequest, func(string)) {
	t.Helper()
	var (
		mu       sync.Mutex
		requests []recordedRequest
		known    = map[string]bool{}
		nextID   = 1000
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, recordedRequest{method: r.Method, path: r.URL.Path, query: r.URL.Query(), body: body})
		switch r.Method {
		case http.MethodPost:
			nextID++
			id := fmt.Sprintf("%d", nextID)
			known[id] = true
			if r.URL.Query().Get("wait") != "true" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_, _ = fmt.Fprintf(w, `{"id":%q,"embeds":[]}`, id)
		case http.MethodPatch:
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			if !known[id] {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message": "Unknown Message", "code": 10008}`))
				return
			}
			_, _ = fmt.Fprintf(w, `{"id":%q}`, id)
		}
	}))
	t.Cleanup(server.Close)
	recorded := func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), requests...)
	}
	forget := func(id string) {
		mu.Lock()
		defer mu.Unlock()
		delete(known, id)
	}
	return server, recorded, forget
}

func embedOf(t *testing.T, body []byte) discordEmbed {
	t.Helper()
	var payload discordPayload
	require.NoError(t, json.Unmarshal(body, &payload), string(body))
	require.Len(t, payload.Embeds, 1)
	return payload.Embeds[0]
}

// To verify: render the card from the delivery's snapshot instead of s.versions; the second
// edit shows one artifact.
func TestDiscordCardIsPostedOnceAndEdited(t *testing.T) {
	server, recorded, forget := discordServer(t)
	versionID := primitive.NewObjectID()
	versions := &fakeVersions{versions: map[primitive.ObjectID]*model.SpecificAppWithoutIDs{}}
	s := &service{rdb: miniRedis(t), versions: versions, client: policy(true).newClient()}
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatDiscord, URL: server.URL + "/api/webhooks/1/tok?thread_id=42", Enabled: true}
	ctx := context.Background()

	first := storedVersion(versionID, false, "a.exe")
	versions.set(first)
	result := s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionUploaded, first))
	require.True(t, result.success, result.log.Error)
	assert.Equal(t, http.StatusOK, result.log.StatusCode)

	second := storedVersion(versionID, false, "a.exe", "b.msi")
	versions.set(second)
	// The older upload is delivered again after the newer one is stored.
	result = s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionUploaded, first))
	require.True(t, result.success, result.log.Error)

	published := storedVersion(versionID, true, "a.exe", "b.msi")
	versions.set(published)
	result = s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionPublished, published))
	require.True(t, result.success, result.log.Error)

	requests := recorded()
	require.Len(t, requests, 3)
	assert.Equal(t, http.MethodPost, requests[0].method)
	assert.Equal(t, "/api/webhooks/1/tok", requests[0].path)
	assert.Equal(t, "true", requests[0].query.Get("wait"))
	assert.Equal(t, "42", requests[0].query.Get("thread_id"))
	assert.Contains(t, string(requests[0].body), `"username":"faynoSync"`)
	for _, req := range requests[1:] {
		assert.Equal(t, http.MethodPatch, req.method)
		assert.Equal(t, "/api/webhooks/1/tok/messages/1001", req.path)
		assert.Equal(t, "42", req.query.Get("thread_id"), "the edit stays in the thread")
		assert.Empty(t, req.query.Get("wait"))
		assert.NotContains(t, string(req.body), "username")
	}

	edited := embedOf(t, requests[1].body)
	assert.Equal(t, "myapp 1.2.0 (stable)", edited.Title)
	assert.Contains(t, edited.Fields[len(edited.Fields)-1].Value, "b.msi", "the retry shows the version as stored now")
	final := embedOf(t, requests[2].body)
	assert.Equal(t, colorGreen, final.Color)
	assert.Equal(t, "version.published · by alice", final.Footer.Text)

	// Someone deleted the message in Discord: the next event posts a new one.
	forget("1001")
	result = s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionUnpublished, published))
	require.True(t, result.success, result.log.Error)
	requests = recorded()
	require.Len(t, requests, 5)
	assert.Equal(t, http.MethodPatch, requests[3].method)
	assert.Equal(t, http.MethodPost, requests[4].method)

	state, err := getMessageState(ctx, s.rdb, buildMessageStateKey(hook.ID, versionID), &discordMessenger{})
	require.NoError(t, err)
	assert.Equal(t, "1002", state.MessageID)
}

// To verify: drop the Target check in discordMessenger.update; the card posted by webhook 1
// is edited through webhook 2 instead of posted there anew.
func TestDiscordCardFollowsTheWebhook(t *testing.T) {
	server, recorded, _ := discordServer(t)
	versionID := primitive.NewObjectID()
	versions := &fakeVersions{versions: map[primitive.ObjectID]*model.SpecificAppWithoutIDs{}}
	s := &service{rdb: miniRedis(t), versions: versions, client: policy(true).newClient()}
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatDiscord, Enabled: true}
	version := storedVersion(versionID, false, "a.exe")
	versions.set(version)

	for _, path := range []string{"/api/webhooks/1/tok", "/api/webhooks/1/new-token", "/api/webhooks/2/other", "/api/webhooks/2/other?thread_id=9"} {
		hook.URL = server.URL + path
		result := s.attempt(context.Background(), hook, versionDelivery(t, hook, EventVersionUploaded, version))
		require.True(t, result.success, "%s: %s", path, result.log.Error)
	}

	var got []string
	for _, r := range recorded() {
		got = append(got, r.method+" "+r.path+"?"+r.query.Get("thread_id"))
	}
	assert.Equal(t, []string{
		"POST /api/webhooks/1/tok?",
		"PATCH /api/webhooks/1/new-token/messages/1001?",
		"POST /api/webhooks/2/other?",
		"POST /api/webhooks/2/other?9",
	}, got)
}

func TestDiscordCardDeletedVersion(t *testing.T) {
	server, recorded, _ := discordServer(t)
	versionID := primitive.NewObjectID()
	versions := &fakeVersions{versions: map[primitive.ObjectID]*model.SpecificAppWithoutIDs{}}
	s := &service{rdb: miniRedis(t), versions: versions, client: policy(true).newClient()}
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatDiscord, URL: server.URL + "/api/webhooks/1/tok", Enabled: true}
	ctx := context.Background()
	key := buildMessageStateKey(hook.ID, versionID)

	version := storedVersion(versionID, true, "a.exe")
	versions.set(version)
	require.True(t, s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionUploaded, version)).success)

	// The version is gone by the time a refresh is delivered.
	versions.versions = map[primitive.ObjectID]*model.SpecificAppWithoutIDs{}
	result := s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionUpdated, version))
	require.True(t, result.success, result.log.Error)

	requests := recorded()
	require.Len(t, requests, 2)
	card := embedOf(t, requests[1].body)
	assert.Equal(t, "myapp 1.2.0 (stable) deleted", card.Title)
	assert.NotContains(t, string(requests[1].body), "https://cdn.example.com", "no links to deleted files")
	exists, _ := hasMessageState(ctx, s.rdb, key)
	assert.True(t, exists, "the deleted card stays editable until its state expires")

	// To verify: drop the state after a deleted render in deliverMessage; the upload queued
	// before the deletion posts a second card.
	result = s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionUploaded, version))
	require.True(t, result.success, result.log.Error)
	requests = recorded()
	require.Len(t, requests, 3)
	assert.Equal(t, http.MethodPatch, requests[2].method, "a late event edits the deleted card")
	assert.Equal(t, "myapp 1.2.0 (stable) deleted", embedOf(t, requests[2].body).Title)
	assert.NotContains(t, string(requests[2].body), "https://cdn.example.com", "no links to deleted files")

	require.NoError(t, s.rdb.Del(ctx, key).Err())
	result = s.attempt(ctx, hook, versionDelivery(t, hook, EventVersionUpdated, version))
	require.True(t, result.success)
	assert.Len(t, recorded(), 3, "a refresh without a card sends nothing")
}

func TestDiscordCardFailures(t *testing.T) {
	versionID := primitive.NewObjectID()
	version := storedVersion(versionID, false, "a.exe")
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatDiscord, Enabled: true}

	t.Run("loader error is retried", func(t *testing.T) {
		s := &service{rdb: miniRedis(t), versions: &fakeVersions{err: errors.New("mongo down")}, client: policy(true).newClient()}
		hook.URL = "http://127.0.0.1:1/api/webhooks/1/tok"
		result := s.attempt(context.Background(), hook, versionDelivery(t, hook, EventVersionUploaded, version))
		assert.False(t, result.success)
		assert.True(t, result.retryable)
		assert.Contains(t, result.log.Error, "mongo down")
	})

	t.Run("rate limit keeps Retry-After", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer server.Close()
		s := &service{rdb: miniRedis(t), client: policy(true).newClient()}
		hook.URL = server.URL + "/api/webhooks/1/tok"
		result := s.attempt(context.Background(), hook, versionDelivery(t, hook, EventVersionUploaded, version))
		assert.False(t, result.success)
		assert.True(t, result.retryable)
		assert.Equal(t, 7*time.Second, result.retryAfter)
		assert.Equal(t, http.StatusTooManyRequests, result.log.StatusCode)
	})

	t.Run("blocked address is not retried", func(t *testing.T) {
		s := &service{rdb: miniRedis(t), client: policy(false).newClient()}
		hook.URL = "http://127.0.0.1:1/api/webhooks/1/tok"
		result := s.attempt(context.Background(), hook, versionDelivery(t, hook, EventVersionUploaded, version))
		assert.False(t, result.retryable)
		assert.Contains(t, result.log.Error, ErrBlockedAddress.Error())
	})
}

func TestDiscordWithoutRedisPostsEveryEvent(t *testing.T) {
	server, recorded, _ := discordServer(t)
	s := &service{client: policy(true).newClient()}
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatDiscord, URL: server.URL + "/api/webhooks/1/tok", Enabled: true}
	version := storedVersion(primitive.NewObjectID(), false, "a.exe")

	for _, event := range []string{EventVersionUploaded, EventVersionPublished, EventVersionUpdated} {
		require.True(t, s.attempt(context.Background(), hook, versionDelivery(t, hook, event, version)).success)
	}
	requests := recorded()
	require.Len(t, requests, 2, "a refresh has no card to edit")
	for _, req := range requests {
		assert.Equal(t, http.MethodPost, req.method)
	}
}

func TestDiscordNonVersionEventsPostNewMessages(t *testing.T) {
	server, recorded, _ := discordServer(t)
	s := &service{rdb: miniRedis(t), client: policy(true).newClient()}
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatDiscord, URL: server.URL + "/api/webhooks/1/tok", Enabled: true}
	delivery := &Delivery{ID: primitive.NewObjectID(), Event: EventPing, Payload: envelopeJSON(t, EventPing, nil, PingData{Message: "hi"})}

	require.True(t, s.attempt(context.Background(), hook, delivery).success)
	require.True(t, s.attempt(context.Background(), hook, delivery).success)
	requests := recorded()
	require.Len(t, requests, 2)
	assert.Equal(t, "myapp: test delivery", embedOf(t, requests[1].body).Title)
}

type slackCall struct {
	method  string
	channel string
	ts      string
	text    string
	blocks  string
	auth    string
}

// slackAPI stands in for slack.com/api. respond decides the answer to each call.
func slackAPI(t *testing.T, respond func(call slackCall, w http.ResponseWriter)) func() []slackCall {
	t.Helper()
	var (
		mu    sync.Mutex
		calls []slackCall
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		call := slackCall{
			method: strings.TrimPrefix(r.URL.Path, "/api/"), channel: r.FormValue("channel"), ts: r.FormValue("ts"),
			text: r.FormValue("text"), blocks: r.FormValue("blocks"), auth: r.Header.Get("Authorization") + r.FormValue("token"),
		}
		mu.Lock()
		calls = append(calls, call)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		respond(call, w)
	}))
	t.Cleanup(server.Close)
	prev := slackAPIURL
	slackAPIURL = server.URL + "/api/"
	t.Cleanup(func() { slackAPIURL = prev })
	return func() []slackCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]slackCall(nil), calls...)
	}
}

// To verify: send the blocks with a different structure than slackMessage builds, or drop
// the message_not_found handling in slackError; the assertions below fail.
func TestSlackBotCardAgainstSlackAPI(t *testing.T) {
	var posts atomic.Int32
	deleted := atomic.Bool{}
	calls := slackAPI(t, func(call slackCall, w http.ResponseWriter) {
		switch call.method {
		case "chat.postMessage":
			n := posts.Add(1)
			_, _ = fmt.Fprintf(w, `{"ok":true,"channel":"C0123ABCD","ts":"1700000000.00%d"}`, n)
		case "chat.update":
			if deleted.Load() {
				_, _ = w.Write([]byte(`{"ok":false,"error":"message_not_found"}`))
				return
			}
			_, _ = fmt.Fprintf(w, `{"ok":true,"channel":%q,"ts":%q}`, call.channel, call.ts)
		}
	})

	rdb := miniRedis(t)
	versionID := primitive.NewObjectID()
	versions := &fakeVersions{versions: map[primitive.ObjectID]*model.SpecificAppWithoutIDs{}}
	s := &service{rdb: rdb, versions: versions}
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatSlackBot, Channel: "#releases", Enabled: true}
	bot := &slackBotMessenger{api: newSlackClient("xoxb-test-token"), channel: hook.Channel}
	ctx := context.Background()

	version := storedVersion(versionID, false, "a.exe")
	versions.set(version)
	require.NoError(t, s.deliverMessage(ctx, bot, hook, versionDelivery(t, hook, EventVersionUploaded, version)))
	versions.set(storedVersion(versionID, true, "a.exe", "b.msi"))
	require.NoError(t, s.deliverMessage(ctx, bot, hook, versionDelivery(t, hook, EventVersionPublished, version)))

	got := calls()
	require.Len(t, got, 2)
	assert.Equal(t, "chat.postMessage", got[0].method)
	assert.Equal(t, "#releases", got[0].channel)
	assert.Contains(t, got[0].auth, "xoxb-test-token")
	assert.Equal(t, "myapp 1.2.0 (stable)", got[0].text)
	assert.Equal(t, "chat.update", got[1].method)
	assert.Equal(t, "C0123ABCD", got[1].channel, "the edit uses the channel ID Slack answered with")
	assert.Equal(t, "1700000000.001", got[1].ts)

	expected, err := json.Marshal(slackMessage(versionCard(storedEnvelope{
		Event: EventVersionPublished, App: AppRef{Name: "myapp"}, OccurredAt: time.Date(2026, 12, 7, 15, 4, 5, 0, time.UTC), Actor: ptr("alice"),
	}, VersionPayloadFrom(storedVersion(versionID, true, "a.exe", "b.msi")), false)).Blocks)
	require.NoError(t, err)
	assert.JSONEq(t, string(expected), got[1].blocks, "slack-go sends the blocks slackMessage builds")
	assert.Contains(t, got[1].blocks, `\u003chttps://cdn.example.com/myapp/b.msi|windows/amd64 .msi\u003e`)

	deleted.Store(true)
	require.NoError(t, s.deliverMessage(ctx, bot, hook, versionDelivery(t, hook, EventVersionUnpublished, version)))
	deleted.Store(false)
	got = calls()
	require.Len(t, got, 4)
	assert.Equal(t, "chat.update", got[2].method)
	assert.Equal(t, "chat.postMessage", got[3].method, "a message deleted in Slack is posted again")
}

func ptr(s string) *string { return &s }

func TestSlackErrors(t *testing.T) {
	answer := ""
	calls := slackAPI(t, func(call slackCall, w http.ResponseWriter) {
		if answer == "ratelimited" {
			w.Header().Set("Retry-After", "9")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if answer == "500" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprintf(w, `{"ok":false,"error":%q}`, answer)
	})
	bot := &slackBotMessenger{api: newSlackClient("xoxb-test-token"), channel: "#releases"}

	cases := []struct {
		answer     string
		retryable  bool
		retryAfter time.Duration
		status     int
	}{
		{"ratelimited", true, 9 * time.Second, http.StatusTooManyRequests},
		{"500", true, 0, http.StatusInternalServerError},
		{"invalid_auth", false, 0, 0},
		{"token_revoked", false, 0, 0},
		{"account_inactive", false, 0, 0},
		{"channel_not_found", false, 0, 0},
		{"not_in_channel", false, 0, 0},
		{"is_archived", false, 0, 0},
		{"invalid_blocks", false, 0, 0},
		{"internal_error", true, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.answer, func(t *testing.T) {
			answer = tc.answer
			_, err := bot.post(context.Background(), message{title: "t"})
			result := messageResult(time.Now(), 0, err)
			assert.False(t, result.success)
			assert.Equal(t, tc.retryable, result.retryable)
			assert.Equal(t, tc.retryAfter, result.retryAfter)
			assert.Equal(t, tc.status, result.log.StatusCode)
			if tc.status == 0 {
				assert.Equal(t, "slack: "+tc.answer, result.log.Error, "Slack's code goes to the attempt log")
			}
		})
	}

	answer = "channel_not_found"
	before := len(calls())
	assert.ErrorIs(t, bot.update(context.Background(), messageState{Channel: "C1", TS: "1.2", Target: bot.channel}, message{title: "t"}), errMessageGone,
		"an edit in a channel this token cannot see posts anew")
	got := calls()
	require.Len(t, got, before+1)
	assert.Equal(t, "chat.update", got[before].method, "Slack's answer, not the target check, makes it gone")

	result := messageResult(time.Now(), 0, &url.Error{Op: "Post", URL: "https://slack.com/api/chat.postMessage", Err: errors.New("connection reset")})
	assert.True(t, result.retryable, "network errors are retried")
}

func TestVerifySlackToken(t *testing.T) {
	valid := true
	calls := slackAPI(t, func(call slackCall, w http.ResponseWriter) {
		if !valid {
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"team":"Acme","team_id":"T1","user":"faynosync","user_id":"U1","bot_id":"B1"}`))
	})

	identity, err := VerifySlackToken(context.Background(), "xoxb-good")
	require.NoError(t, err)
	assert.Equal(t, "T1", identity.TeamID)
	assert.Equal(t, "Acme", identity.Team)
	assert.Equal(t, "U1", identity.UserID)
	assert.Equal(t, "faynosync", identity.User)
	assert.Equal(t, "auth.test", calls()[0].method)

	valid = false
	_, err = VerifySlackToken(context.Background(), "xoxb-bad")
	assert.ErrorIs(t, err, ErrSlackTokenRejected)
	assert.Contains(t, err.Error(), "invalid_auth")
	assert.NotContains(t, err.Error(), "xoxb-bad")

	slackAPIURL = "http://127.0.0.1:1/api/"
	_, err = VerifySlackToken(context.Background(), "xoxb-bad")
	assert.ErrorIs(t, err, ErrSlackTokenUnverified)
}

func TestSlackSettingsViewNeverHasTheToken(t *testing.T) {
	settings := &SlackSettings{Owner: "admin", BotToken: "xoxb-secret", TeamID: "T1", UpdatedAt: time.Now()}
	body, err := json.Marshal(settings.View())
	require.NoError(t, err)
	assert.NotContains(t, string(body), "xoxb-secret")
	assert.Contains(t, string(body), `"configured":true`)

	body, err = json.Marshal((*SlackSettings)(nil).View())
	require.NoError(t, err)
	assert.JSONEq(t, `{"configured":false}`, string(body))
}

// To verify: in deliveryEvent return version.updated without checking the state; a webhook
// that never posted a card gets refresh deliveries.
func TestDeliveryEventRouting(t *testing.T) {
	rdb := miniRedis(t)
	s := &service{rdb: rdb}
	ctx := context.Background()
	versionID := primitive.NewObjectID()

	subscribed := &Webhook{ID: primitive.NewObjectID(), Format: FormatGeneric, Events: []string{EventVersionUploaded}}
	announcer := &Webhook{ID: primitive.NewObjectID(), Format: FormatDiscord, Events: []string{EventVersionPublished}}
	bot := &Webhook{ID: primitive.NewObjectID(), Format: FormatSlackBot, Events: []string{EventVersionPublished}}
	generic := &Webhook{ID: primitive.NewObjectID(), Format: FormatGeneric, Events: []string{EventVersionPublished}}

	assert.Equal(t, EventVersionUploaded, s.deliveryEvent(ctx, subscribed, EventVersionUploaded, versionID))
	assert.Equal(t, "", s.deliveryEvent(ctx, announcer, EventVersionUploaded, versionID), "no card yet")

	posting := buildMessageStateKey(announcer.ID, versionID) + ":lock"
	require.NoError(t, rdb.Set(ctx, posting, "holder", time.Minute).Err())
	assert.Equal(t, EventVersionUpdated, s.deliveryEvent(ctx, announcer, EventVersionUploaded, versionID), "a card is being posted")
	require.NoError(t, rdb.Del(ctx, posting).Err())

	require.NoError(t, rdb.Set(ctx, buildMessageStateKey(announcer.ID, versionID), `{"message_id":"1"}`, time.Hour).Err())
	require.NoError(t, rdb.Set(ctx, buildMessageStateKey(bot.ID, versionID), `{"channel":"C1","ts":"1.2"}`, time.Hour).Err())
	require.NoError(t, rdb.Set(ctx, buildMessageStateKey(generic.ID, versionID), `x`, time.Hour).Err())
	assert.Equal(t, EventVersionUpdated, s.deliveryEvent(ctx, announcer, EventVersionUploaded, versionID))
	assert.Equal(t, EventVersionUpdated, s.deliveryEvent(ctx, bot, EventVersionUpdated, versionID))
	assert.Equal(t, "", s.deliveryEvent(ctx, generic, EventVersionUploaded, versionID), "generic webhooks have no card")
	assert.Equal(t, "", s.deliveryEvent(ctx, announcer, EventVersionUploaded, primitive.NilObjectID))
	assert.Equal(t, "", (&service{}).deliveryEvent(ctx, announcer, EventVersionUploaded, versionID), "no Redis, no cards")
}

func TestMessageStateKeyIsPerWebhook(t *testing.T) {
	versionID := primitive.NewObjectID()
	a, b := primitive.NewObjectID(), primitive.NewObjectID()
	assert.NotEqual(t, buildMessageStateKey(a, versionID), buildMessageStateKey(b, versionID))
	assert.True(t, strings.HasPrefix(buildMessageStateKey(a, versionID), "webhook_message:"))
}

func TestSlackBotWithoutRedisSkipsRefresh(t *testing.T) {
	calls := slackAPI(t, func(call slackCall, w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C1","ts":"1.1"}`))
	})
	s := &service{}
	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatSlackBot, Channel: "C0123ABCD"}
	bot := &slackBotMessenger{api: newSlackClient("xoxb-t"), channel: hook.Channel}
	version := storedVersion(primitive.NewObjectID(), false, "a.exe")

	require.NoError(t, s.deliverMessage(context.Background(), bot, hook, versionDelivery(t, hook, EventVersionUploaded, version)))
	require.NoError(t, s.deliverMessage(context.Background(), bot, hook, versionDelivery(t, hook, EventVersionUpdated, version)))
	assert.Len(t, calls(), 1)
}

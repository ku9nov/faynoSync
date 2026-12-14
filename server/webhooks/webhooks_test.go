package webhooks

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"faynoSync/server/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

func policy(allowPrivate bool) addressPolicy {
	return addressPolicy{allowPrivate: func() bool { return allowPrivate }}
}

// To verify: drop a prefix from alwaysBlockedPrefixes or privatePrefixes, or the
// embeddedIPv4 unwrapping; the matching row fails.
func TestCheckAddrBlocksPrivateAndLinkLocal(t *testing.T) {
	cases := []struct {
		addr             string
		blockedByDefault bool
		blockedAlways    bool
	}{
		{"8.8.8.8", false, false},
		{"2606:4700:4700::1111", false, false},
		{"127.0.0.1", true, false},
		{"10.1.2.3", true, false},
		{"172.16.0.1", true, false},
		{"172.31.255.255", true, false},
		{"192.168.1.10", true, false},
		{"100.64.0.1", true, false},
		{"::1", true, false},
		{"fd00::1", true, false},
		{"169.254.169.254", true, true},
		{"fe80::1", true, true},
		{"0.0.0.0", true, true},
		{"::", true, true},
		{"224.0.0.1", true, true},
		{"255.255.255.255", true, true},
		{"::ffff:127.0.0.1", true, false},
		{"::ffff:169.254.169.254", true, true},
		{"64:ff9b::a9fe:a9fe", true, true},
		{"64:ff9b::0a00:0001", true, false},
		{"64:ff9b:1::a9fe:a9fe", true, true},
		{"64:ff9b:1:ffff::808:808", true, true},
		{"2002:a9fe:a9fe::1", true, true},
		{"::7f00:1", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.addr, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)

			err := policy(false).checkAddr(addr)
			assert.Equal(t, tc.blockedByDefault, err != nil, "default policy: %v", err)
			if err != nil {
				assert.ErrorIs(t, err, ErrBlockedAddress)
			}

			err = policy(true).checkAddr(addr)
			assert.Equal(t, tc.blockedAlways, err != nil, "allow-private policy: %v", err)
		})
	}
}

// To verify: make control parse the host but skip checkAddr; the test fails.
func TestControlChecksTheConnectedAddress(t *testing.T) {
	p := policy(false)
	assert.ErrorIs(t, p.control("tcp4", "10.0.0.5:443", nil), ErrBlockedAddress)
	assert.ErrorIs(t, p.control("tcp6", "[fe80::1%eth0]:443", nil), ErrBlockedAddress)
	assert.ErrorIs(t, p.control("tcp", "not-an-address", nil), ErrBlockedAddress)
	assert.NoError(t, p.control("tcp4", "93.184.216.34:443", nil))
}

func TestValidateURL(t *testing.T) {
	cases := []struct {
		url     string
		private bool
		wantErr bool
	}{
		{"https://discord.com/api/webhooks/1/abc", false, false},
		{"http://hooks.example.com/in", false, false},
		{"ftp://example.com/x", false, true},
		{"https://", false, true},
		{"https://user:pass@example.com/x", false, true},
		{"https://localhost:8080/x", false, true},
		{"https://api.localhost/x", false, true},
		{"https://localhost:8080/x", true, false},
		{"https://127.0.0.1/x", false, true},
		{"https://127.0.0.1/x", true, false},
		{"https://[::1]/x", false, true},
		{"https://169.254.169.254/latest", true, true},
		{"https://example.com:8443/hook", false, false},
		{"https://example.com:65535/hook", false, false},
		{"https://example.com:65536/hook", false, true},
		{"https://example.com:0/hook", false, true},
		{"mailto:someone@example.com", false, true},
		{"https://example.com/" + strings.Repeat("a", maxURLLength), false, true},
	}
	for _, tc := range cases {
		err := policy(tc.private).validateURL(tc.url)
		assert.Equal(t, tc.wantErr, err != nil, "%s (allow private %t): %v", tc.url, tc.private, err)
	}
}

// The name resolves only at dial time; the dial check must still refuse it.
// To verify: remove Control from the dialer in newClient; the request reaches the server.
func TestClientRefusesHostnameResolvingToLoopback(t *testing.T) {
	reached := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	}))
	defer server.Close()

	port := server.URL[strings.LastIndex(server.URL, ":")+1:]
	req, err := http.NewRequest(http.MethodPost, "http://localhost:"+port+"/", nil)
	require.NoError(t, err)

	_, err = policy(false).newClient().Do(req)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBlockedAddress)
	assert.False(t, reached)
}

// To verify: remove CheckRedirect from newClient; the redirect target is reached.
func TestClientDoesNotFollowRedirects(t *testing.T) {
	targetReached := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetReached = true
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatGeneric, URL: redirector.URL, Secret: "s"}
	delivery := &Delivery{ID: primitive.NewObjectID(), Event: EventPing, Payload: `{"event":"ping"}`}
	result := attempt(context.Background(), policy(true).newClient(), hook, delivery)

	assert.False(t, targetReached)
	assert.False(t, result.success)
	assert.False(t, result.retryable)
	assert.Equal(t, http.StatusTemporaryRedirect, result.log.StatusCode)
	assert.Contains(t, result.log.Error, "redirects are not followed")
}

func TestSignMatchesReceiverVerification(t *testing.T) {
	body := []byte(`{"event":"ping"}`)
	signature := Sign("whsec_test", 1700000000, body)

	mac := hmac.New(sha256.New, []byte("whsec_test"))
	mac.Write([]byte("1700000000." + string(body)))
	assert.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), signature)
	assert.NotEqual(t, signature, Sign("whsec_test", 1700000001, body))
}

func TestGenerateSecret(t *testing.T) {
	secret, prefix, err := GenerateSecret()
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(secret, SecretPrefix))
	assert.Len(t, secret, len(SecretPrefix)+2*secretRandomLength)
	assert.True(t, strings.HasPrefix(secret, prefix))
	other, _, err := GenerateSecret()
	require.NoError(t, err)
	assert.NotEqual(t, secret, other)
}

// To verify: skip the signature header or sign the body without the timestamp; the
// receiver check below fails.
func TestAttemptSendsSignedGenericPayload(t *testing.T) {
	var gotHeaders http.Header
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatGeneric, URL: server.URL, Secret: "whsec_abc"}
	delivery := &Delivery{ID: primitive.NewObjectID(), Event: EventVersionPublished, Payload: `{"payload_version":1,"event":"version.published"}`}

	result := attempt(context.Background(), policy(true).newClient(), hook, delivery)

	require.True(t, result.success, result.log.Error)
	assert.Equal(t, http.StatusNoContent, result.log.StatusCode)
	assert.Equal(t, delivery.Payload, string(gotBody))
	assert.Equal(t, EventVersionPublished, gotHeaders.Get(HeaderEvent))
	assert.Equal(t, delivery.ID.Hex(), gotHeaders.Get(HeaderDelivery))
	assert.Equal(t, "application/json", gotHeaders.Get("Content-Type"))
	timestamp, err := strconv.ParseInt(gotHeaders.Get(HeaderTimestamp), 10, 64)
	require.NoError(t, err)
	assert.Equal(t, Sign("whsec_abc", timestamp, gotBody), gotHeaders.Get(HeaderSignature))
}

func TestAttemptClassifiesFailures(t *testing.T) {
	status := http.StatusTooManyRequests
	var signature string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signature = r.Header.Get(HeaderSignature)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(strings.Repeat("x", 2000)))
	}))
	defer server.Close()

	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatGeneric, URL: server.URL}
	delivery := &Delivery{ID: primitive.NewObjectID(), Event: EventPing, Payload: `{}`}

	result := attempt(context.Background(), policy(true).newClient(), hook, delivery)
	assert.False(t, result.success)
	assert.True(t, result.retryable)
	assert.Equal(t, 2*time.Minute, result.retryAfter)
	assert.Len(t, result.log.ResponseSnippet, snippetLimit)
	assert.Empty(t, signature, "no secret, no signature")

	status = http.StatusNotFound
	result = attempt(context.Background(), policy(true).newClient(), hook, delivery)
	assert.False(t, result.success)
	assert.False(t, result.retryable)

	blocked := attempt(context.Background(), policy(false).newClient(), hook, delivery)
	assert.False(t, blocked.success)
	assert.False(t, blocked.retryable, "a blocked address is not retried")
	assert.Contains(t, blocked.log.Error, ErrBlockedAddress.Error())
}

// To verify: drop redactURL in attempt or in discordMessenger.send; the token in the path
// reaches the attempt log.
func TestTransportErrorsHideTheURLPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	target := server.URL + "/api/webhooks/1/secret-token?thread_id=hidden"
	server.Close()

	hook := &Webhook{ID: primitive.NewObjectID(), Format: FormatGeneric, URL: target}
	delivery := &Delivery{ID: primitive.NewObjectID(), Event: EventPing, Payload: `{}`}
	results := map[string]attemptResult{"generic": attempt(context.Background(), policy(true).newClient(), hook, delivery)}
	_, err := (&discordMessenger{client: policy(true).newClient(), url: target}).post(context.Background(), message{title: "t"})
	results["discord"] = messageResult(time.Now(), 0, err)

	for name, result := range results {
		assert.True(t, result.retryable, name)
		assert.Contains(t, result.log.Error, server.URL, name)
		assert.NotContains(t, result.log.Error, "secret-token", name)
		assert.NotContains(t, result.log.Error, "hidden", name)
	}
}

func TestClassifyStatus(t *testing.T) {
	cases := map[int][2]bool{
		200: {true, false},
		204: {true, false},
		301: {false, false},
		400: {false, false},
		404: {false, false},
		408: {false, true},
		425: {false, true},
		429: {false, true},
		500: {false, true},
		503: {false, true},
	}
	for status, want := range cases {
		success, retryable := classifyStatus(status)
		assert.Equal(t, want, [2]bool{success, retryable}, "status %d", status)
	}
}

func TestNextDelay(t *testing.T) {
	for attempt, base := range retryDelays {
		delay := nextDelay(attempt+1, 0)
		assert.GreaterOrEqual(t, delay, base-base/10, "attempt %d", attempt+1)
		assert.LessOrEqual(t, delay, base+base/10, "attempt %d", attempt+1)
	}
	assert.Equal(t, 6, maxAttempts)
	assert.Equal(t, 45*time.Minute, nextDelay(1, 45*time.Minute), "Retry-After longer than the schedule wins")
	assert.Equal(t, maxRetryAfter, nextDelay(1, 24*time.Hour), "Retry-After is capped")
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, 30*time.Second, parseRetryAfter("30", now))
	assert.Equal(t, 1500*time.Millisecond, parseRetryAfter("1.5", now))
	assert.Equal(t, maxRetryAfter, parseRetryAfter("10000000000", now), "capped before it can overflow")
	assert.Equal(t, time.Duration(0), parseRetryAfter("", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("-3", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("soon", now))
	assert.Equal(t, 90*time.Second, parseRetryAfter(now.Add(90*time.Second).Format(http.TimeFormat), now))
}

func TestMaskURL(t *testing.T) {
	assert.Equal(t, "https://discord.com/api/webhooks/123/***", MaskURL(FormatDiscord, "https://discord.com/api/webhooks/123/secret-token?wait=true"))
	assert.Equal(t, "https://hooks.slack.com/services/T0/B0/***", MaskURL(FormatSlack, "https://hooks.slack.com/services/T0/B0/xyz"))
	assert.Equal(t, "https://example.com/hook?x=1", MaskURL(FormatGeneric, "https://example.com/hook?x=1"))
	assert.Equal(t, "https://example.com", MaskURL(FormatSlack, "https://example.com"))
}

func TestNormalizeEvents(t *testing.T) {
	events, err := NormalizeEvents(FormatGeneric, []string{EventTufBumpFailed, EventVersionPublished, EventVersionUploaded, EventVersionPublished})
	require.NoError(t, err)
	assert.Equal(t, []string{EventVersionUploaded, EventVersionPublished, EventTufBumpFailed}, events)

	_, err = NormalizeEvents(FormatGeneric, nil)
	assert.ErrorIs(t, err, ErrInvalidWebhook)
	_, err = NormalizeEvents(FormatGeneric, []string{EventPing})
	assert.ErrorIs(t, err, ErrInvalidWebhook, "ping is not subscribable")
	_, err = NormalizeEvents(FormatDiscord, []string{EventVersionUpdated})
	assert.ErrorIs(t, err, ErrInvalidWebhook, "version.updated is internal")
	_, err = NormalizeEvents(FormatGeneric, []string{"version.created"})
	assert.ErrorIs(t, err, ErrInvalidWebhook)
}

// To verify: drop the FormatSlack check in NormalizeEvents; the incoming webhook accepts uploads.
func TestNormalizeEventsUploadedNeedsAnEditableFormat(t *testing.T) {
	for _, format := range []string{FormatGeneric, FormatDiscord, FormatSlackBot} {
		_, err := NormalizeEvents(format, []string{EventVersionUploaded})
		assert.NoError(t, err, format)
	}
	_, err := NormalizeEvents(FormatSlack, []string{EventVersionUploaded, EventVersionPublished})
	assert.ErrorIs(t, err, ErrInvalidWebhook)
}

func TestValidateSlackChannel(t *testing.T) {
	for _, channel := range []string{"C0123ABCD", "G01ABC", "#releases", " #релізи "} {
		_, err := ValidateSlackChannel(channel)
		assert.NoError(t, err, channel)
	}
	for _, channel := range []string{"", "#", "releases", "c0123", "C0", "#rel eases", "#" + strings.Repeat("a", maxSlackChannelLength)} {
		_, err := ValidateSlackChannel(channel)
		assert.ErrorIs(t, err, ErrInvalidWebhook, channel)
	}
}

func TestValidateSlackToken(t *testing.T) {
	assert.NoError(t, ValidateSlackToken("xoxb-123-456-abc"))
	for _, token := range []string{"", "xoxp-123", "xoxe.xoxb-1-abc", "xoxb-12 3", "xoxb-" + strings.Repeat("a", maxSlackTokenLength)} {
		assert.ErrorIs(t, ValidateSlackToken(token), ErrInvalidSlackToken, token)
	}
}

func TestValidateNameAndFormat(t *testing.T) {
	name, err := ValidateName("  Releases  ")
	require.NoError(t, err)
	assert.Equal(t, "Releases", name)
	_, err = ValidateName("   ")
	assert.Error(t, err)
	_, err = ValidateName(strings.Repeat("я", maxNameLength+1))
	assert.Error(t, err)

	for _, format := range []string{FormatGeneric, FormatDiscord, FormatSlack, FormatSlackBot} {
		assert.NoError(t, ValidateFormat(format))
	}
	assert.Error(t, ValidateFormat("teams"))
}

func TestVersionPayloadFrom(t *testing.T) {
	rollout := 25
	version := &model.SpecificAppWithoutIDs{
		ID:             primitive.NewObjectID(),
		Version:        "1.4.2",
		Channel:        "stable",
		Published:      true,
		RolloutPercent: &rollout,
		Changelog:      []model.Changelog{{Changes: "Fix crash"}, {Changes: "  "}, {Changes: "Faster start"}},
		Artifacts: []model.SpecificArtifactsWithoutIDs{
			{Link: "https://cdn/x.exe", Platform: "windows", Arch: "amd64", Package: ".exe"},
			{Link: ""},
		},
	}
	payload := VersionPayloadFrom(version)
	assert.Equal(t, 25, payload.RolloutPercent)
	assert.Equal(t, "Fix crash\nFaster start", payload.Changelog)
	assert.Len(t, payload.Artifacts, 1)

	version.RolloutPercent = nil
	assert.Equal(t, 100, VersionPayloadFrom(version).RolloutPercent)
}

// To verify: In VersionEventData drop the switch on the event; a version unpublished
// before the payload is built reports published=false in version.published.
func TestVersionEventDataFollowsTheEvent(t *testing.T) {
	version := &model.SpecificAppWithoutIDs{ID: primitive.NewObjectID(), Version: "1.0.0", Published: false}
	assert.True(t, VersionEventData(version, EventVersionPublished).Version.Published)

	version.Published = true
	assert.False(t, VersionEventData(version, EventVersionUnpublished).Version.Published)
	assert.True(t, VersionEventData(version, EventVersionDeleted).Version.Published, "deleted keeps the stored state")
}

func envelopeJSON(t *testing.T, event string, actor *string, data any) string {
	t.Helper()
	body, err := json.Marshal(Envelope{
		PayloadVersion: PayloadVersion,
		DeliveryID:     primitive.NewObjectID().Hex(),
		Event:          event,
		OccurredAt:     time.Date(2026, 12, 7, 15, 4, 5, 0, time.UTC),
		App:            AppRef{ID: primitive.NewObjectID().Hex(), Name: "myapp"},
		Actor:          actor,
		Data:           data,
	})
	require.NoError(t, err)
	return string(body)
}

// To verify: drop AllowedMentions from discordMessage; the mentions assertion fails.
func TestRenderDiscordVersionPublished(t *testing.T) {
	actor := "alice"
	payload := envelopeJSON(t, EventVersionPublished, &actor, VersionData{Version: VersionPayload{
		Version: "1.4.2", Channel: "stable", Published: true, RolloutPercent: 20,
		Changelog: "@everyone Fix crash",
		Artifacts: []ArtifactPayload{{Platform: "windows", Arch: "amd64", Package: ".exe"}},
	}})

	body, err := renderBody(FormatDiscord, payload)
	require.NoError(t, err)

	var msg discordPayload
	require.NoError(t, json.Unmarshal(body, &msg))
	require.Len(t, msg.Embeds, 1)
	embed := msg.Embeds[0]
	assert.Equal(t, "myapp 1.4.2 published (stable)", embed.Title)
	assert.Equal(t, colorGreen, embed.Color)
	assert.Equal(t, "@everyone Fix crash", embed.Description)
	assert.Equal(t, "version.published · by alice", embed.Footer.Text)
	assert.Equal(t, "2026-12-07T15:04:05Z", embed.Timestamp)
	assert.Contains(t, string(body), `"allowed_mentions":{"parse":[]}`)

	fields := map[string]string{}
	for _, field := range embed.Fields {
		fields[field.Name] = field.Value
	}
	assert.Equal(t, "20%", fields["Rollout"])
	assert.Equal(t, "windows/amd64 .exe", fields["Artifacts"])
}

// To verify: remove escapeSlack from the section text; <!channel> reaches Slack unescaped.
func TestRenderSlackEscapesMentions(t *testing.T) {
	payload := envelopeJSON(t, EventReportGroupCreated, nil, ReportGroupData{ReportGroup: ReportGroupPayload{
		GroupHash: "abc123", Status: "open",
		Event:       model.ReportEvent{Type: "crash", Reason: "<!channel> SIGSEGV & co"},
		Application: ReportApplicationFields{Version: "1.4.2", Channel: "stable"},
		System:      model.ReportSystem{Platform: "windows", Arch: "amd64"},
		Count:       1,
	}})

	body, err := renderBody(FormatSlack, payload)
	require.NoError(t, err)
	text := string(body)
	assert.NotContains(t, text, "<!channel>")
	assert.Contains(t, text, "&lt;!channel&gt; SIGSEGV &amp; co")
	assert.Contains(t, text, "myapp: new report group (crash)")
	assert.Contains(t, text, `"type":"header"`)
	assert.Contains(t, text, "report_group.created")
}

func TestRenderFailureEventsUseCodeBlocks(t *testing.T) {
	expires := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)
	payload := envelopeJSON(t, EventTufBumpFailed, nil, TufBumpFailedData{
		Stage: BumpStageResign, Roles: []string{"snapshot", "timestamp"}, Error: "key ``` missing", ExpiresAt: &expires,
	})
	body, err := renderBody(FormatDiscord, payload)
	require.NoError(t, err)
	var msg discordPayload
	require.NoError(t, json.Unmarshal(body, &msg))
	assert.Equal(t, "myapp: TUF online metadata re-sign failed", msg.Embeds[0].Title)
	assert.Equal(t, "```\nkey ''' missing\n```", msg.Embeds[0].Description)
	assert.Contains(t, string(body), "2026-12-07T16:00:00Z")

	payload = envelopeJSON(t, EventTufPublishFailed, nil, TufPublishFailedData{Task: "remove_artifacts", Version: "1.0.0", Error: "boom"})
	body, err = renderBody(FormatSlack, payload)
	require.NoError(t, err)
	assert.Contains(t, string(body), "myapp: TUF artifact removal failed for 1.0.0")
}

func TestRenderGenericIsTheStoredPayload(t *testing.T) {
	payload := envelopeJSON(t, EventPing, nil, PingData{Message: "hi"})
	body, err := renderBody(FormatGeneric, payload)
	require.NoError(t, err)
	assert.Equal(t, payload, string(body))

	_, err = renderBody(FormatDiscord, "not json")
	assert.Error(t, err)
	_, err = renderBody("teams", payload)
	assert.Error(t, err)
}

func TestRenderTruncatesLongText(t *testing.T) {
	payload := envelopeJSON(t, EventVersionPublished, nil, VersionData{Version: VersionPayload{
		Version: "1.0.0", Changelog: strings.Repeat("a", 10000),
	}})
	body, err := renderBody(FormatDiscord, payload)
	require.NoError(t, err)
	var msg discordPayload
	require.NoError(t, json.Unmarshal(body, &msg))
	assert.Equal(t, maxDescription, len([]rune(msg.Embeds[0].Description)))
}

// To verify: In slackMessage escape after truncate again; the section text grows past
// Slack's 3000-character limit.
func TestRenderSlackStaysWithinLimitAfterEscaping(t *testing.T) {
	payload := envelopeJSON(t, EventVersionPublished, nil, VersionData{Version: VersionPayload{
		Version: "1.0.0", Changelog: strings.Repeat("<&>", 2000),
	}})
	body, err := renderBody(FormatSlack, payload)
	require.NoError(t, err)
	var msg struct {
		Blocks []struct {
			Type string `json:"type"`
			Text *struct {
				Text string `json:"text"`
			} `json:"text"`
		} `json:"blocks"`
	}
	require.NoError(t, json.Unmarshal(body, &msg))
	var section string
	for _, block := range msg.Blocks {
		if block.Type == "section" && block.Text != nil {
			section = block.Text.Text
		}
	}
	require.NotEmpty(t, section)
	assert.LessOrEqual(t, len([]rune(section)), slackSectionLimit)
	assert.NotContains(t, section, "<")
	assert.True(t, strings.HasSuffix(strings.TrimSuffix(section, "…"), ";"), "a split entity is dropped")
}

func TestSlackTruncate(t *testing.T) {
	assert.Equal(t, "a &amp; b", slackTruncate("a & b", 20))
	assert.Equal(t, "ab…", slackTruncate("ab&cd", 5))
	assert.Equal(t, "&lt;…", slackTruncate("<<", 6))
}

func TestNewDeliveryEnvelope(t *testing.T) {
	hook := &Webhook{ID: primitive.NewObjectID(), AppID: primitive.NewObjectID(), Owner: "admin"}
	app := &appMeta{ID: hook.AppID, AppName: "myapp"}
	now := time.Date(2026, 12, 7, 15, 4, 5, 0, time.UTC)

	delivery, err := newDelivery(hook, app, EventVersionDeleted, "", VersionData{}, now)
	require.NoError(t, err)

	var envelope map[string]any
	require.NoError(t, json.Unmarshal([]byte(delivery.Payload), &envelope))
	assert.Equal(t, float64(PayloadVersion), envelope["payload_version"])
	assert.Equal(t, delivery.ID.Hex(), envelope["delivery_id"])
	assert.Equal(t, EventVersionDeleted, envelope["event"])
	assert.Equal(t, "2026-12-07T15:04:05Z", envelope["occurred_at"])
	assert.Nil(t, envelope["actor"], "system events carry a null actor")
	assert.Equal(t, map[string]any{"id": hook.AppID.Hex(), "name": "myapp"}, envelope["app"])
	assert.Equal(t, hook.ID, delivery.WebhookID)
	assert.Equal(t, "admin", delivery.Owner)
}

func TestDeliveryViewHidesNextAttemptWhenFinished(t *testing.T) {
	next := time.Now()
	delivery := &Delivery{ID: primitive.NewObjectID(), Status: StatusSucceeded, NextAttemptAt: &next, Payload: "broken"}
	view := delivery.View()
	assert.Nil(t, view.NextAttemptAt)
	assert.Equal(t, json.RawMessage("null"), view.Payload)
	assert.NotNil(t, view.AttemptLog)

	delivery.Status = StatusPending
	assert.NotNil(t, delivery.View().NextAttemptAt)
}

func TestEmitWithoutStartIsNoop(t *testing.T) {
	currentMu.Lock()
	saved := current
	current = nil
	currentMu.Unlock()
	defer func() {
		currentMu.Lock()
		current = saved
		currentMu.Unlock()
	}()

	called := false
	Emit(primitive.NewObjectID(), EventPing, "", func(context.Context) (any, error) {
		called = true
		return nil, errors.New("must not run")
	})
	time.Sleep(10 * time.Millisecond)
	assert.False(t, called)
}

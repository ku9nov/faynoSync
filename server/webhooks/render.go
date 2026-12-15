package webhooks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	colorGreen  = 0x2ECC71
	colorGray   = 0x95A5A6
	colorOrange = 0xE67E22
	colorRed    = 0xE74C3C
	colorBlue   = 0x3498DB

	maxArtifactLines  = 10
	maxDescription    = 2000
	maxFieldValue     = 1000
	maxTitle          = 150
	slackSectionLimit = 2900
)

type storedEnvelope struct {
	Event      string          `json:"event"`
	OccurredAt time.Time       `json:"occurred_at"`
	App        AppRef          `json:"app"`
	Actor      *string         `json:"actor"`
	Data       json.RawMessage `json:"data"`
	// source is Delivery.SourceEvent; it is not part of the payload.
	source string
}

type message struct {
	title       string
	description string
	// descriptionLabel heads the description in Slack, which has no embed description.
	descriptionLabel string
	code             bool
	fields           []messageField
	artifacts        []ArtifactPayload
	// linkFiles is false once the files are gone: their links would be dead.
	linkFiles bool
	color     int
	footer    string
	timestamp time.Time
}

type messageField struct {
	name   string
	value  string
	inline bool
}

func renderBody(format, payload string) ([]byte, error) {
	if format == FormatGeneric {
		return []byte(payload), nil
	}

	var envelope storedEnvelope
	if err := json.Unmarshal([]byte(payload), &envelope); err != nil {
		return nil, fmt.Errorf("failed to decode stored payload: %w", err)
	}
	msg, err := summarize(envelope)
	if err != nil {
		return nil, err
	}

	switch format {
	case FormatDiscord:
		return marshalJSON(discordMessage(msg))
	case FormatSlack, FormatSlackBot:
		return marshalJSON(slackMessage(msg))
	}
	return nil, fmt.Errorf("unknown webhook format %q", format)
}

// marshalJSON keeps <, > and & as they are: receivers and the delivery log read the text,
// and the default \u003c escaping only obscures it.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func footerText(event string, actor *string) string {
	if actor != nil && *actor != "" {
		return event + " · by " + *actor
	}
	return event
}

func summarize(envelope storedEnvelope) (message, error) {
	app := envelope.App.Name
	msg := message{
		footer:    footerText(envelope.Event, envelope.Actor),
		timestamp: envelope.OccurredAt,
		color:     colorBlue,
	}

	switch envelope.Event {
	case EventVersionPublished, EventVersionUnpublished, EventVersionDeleted:
		var data VersionData
		if err := json.Unmarshal(envelope.Data, &data); err != nil {
			return msg, fmt.Errorf("failed to decode %s data: %w", envelope.Event, err)
		}
		v := data.Version
		verb := strings.TrimPrefix(envelope.Event, "version.")
		msg.title = fmt.Sprintf("%s %s %s", app, v.Version, verb)
		if v.Channel != "" {
			msg.title += fmt.Sprintf(" (%s)", v.Channel)
		}
		msg.fields = append(msg.fields,
			messageField{name: "Channel", value: orDash(v.Channel), inline: true},
			messageField{name: "Critical", value: yesNo(v.Critical), inline: true},
		)
		switch envelope.Event {
		case EventVersionPublished:
			msg.color = colorGreen
			msg.description = v.Changelog
			msg.descriptionLabel = "Changelog"
			if v.RolloutPercent < 100 {
				msg.fields = append(msg.fields, messageField{name: "Rollout", value: fmt.Sprintf("%d%%", v.RolloutPercent), inline: true})
			}
		case EventVersionUnpublished:
			msg.color = colorGray
		case EventVersionDeleted:
			msg.color = colorOrange
		}
		msg.artifacts = v.Artifacts
		msg.linkFiles = envelope.Event != EventVersionDeleted

	case EventReportGroupCreated, EventReportGroupReopened:
		var data ReportGroupData
		if err := json.Unmarshal(envelope.Data, &data); err != nil {
			return msg, fmt.Errorf("failed to decode %s data: %w", envelope.Event, err)
		}
		g := data.ReportGroup
		if envelope.Event == EventReportGroupCreated {
			msg.title = fmt.Sprintf("%s: new report group (%s)", app, g.Event.Type)
			msg.color = colorRed
		} else {
			msg.title = fmt.Sprintf("%s: report group reopened (%s)", app, g.Event.Type)
			msg.color = colorOrange
		}
		msg.description = g.Event.Reason
		msg.descriptionLabel = "Reason"
		msg.fields = append(msg.fields,
			messageField{name: "Version", value: orDash(g.Application.Version), inline: true},
			messageField{name: "Channel", value: orDash(g.Application.Channel), inline: true},
			messageField{name: "Platform", value: orDash(strings.Trim(g.System.Platform+"/"+g.System.Arch, "/")), inline: true},
			messageField{name: "Count", value: fmt.Sprintf("%d", g.Count), inline: true},
			messageField{name: "Group", value: g.GroupHash, inline: true},
		)

	case EventTufPublishFailed:
		var data TufPublishFailedData
		if err := json.Unmarshal(envelope.Data, &data); err != nil {
			return msg, fmt.Errorf("failed to decode %s data: %w", envelope.Event, err)
		}
		what := "TUF publish failed"
		if data.Task == "remove_artifacts" {
			what = "TUF artifact removal failed"
		}
		msg.title = fmt.Sprintf("%s: %s for %s", app, what, data.Version)
		msg.color = colorRed
		msg.description = data.Error
		msg.descriptionLabel = "Error"
		msg.code = true
		msg.fields = append(msg.fields,
			messageField{name: "Task", value: orDash(data.Task), inline: true},
			messageField{name: "Task ID", value: orDash(data.TaskID), inline: true},
		)

	case EventTufBumpFailed:
		var data TufBumpFailedData
		if err := json.Unmarshal(envelope.Data, &data); err != nil {
			return msg, fmt.Errorf("failed to decode %s data: %w", envelope.Event, err)
		}
		msg.title = fmt.Sprintf("%s: TUF online metadata re-sign failed", app)
		msg.color = colorRed
		msg.description = data.Error
		msg.descriptionLabel = "Error"
		msg.code = true
		msg.fields = append(msg.fields,
			messageField{name: "Stage", value: orDash(data.Stage), inline: true},
			messageField{name: "Roles", value: orDash(strings.Join(data.Roles, ", ")), inline: true},
		)
		if data.ExpiresAt != nil {
			msg.fields = append(msg.fields, messageField{name: "Expires at", value: data.ExpiresAt.UTC().Format(time.RFC3339), inline: true})
		}

	case EventPing:
		msg.title = fmt.Sprintf("%s: test delivery", app)
		msg.description = "This is a test delivery from faynoSync."

	default:
		msg.title = fmt.Sprintf("%s: %s", app, envelope.Event)
	}

	return msg, nil
}

// versionCard is the one message a Discord or Slack bot webhook keeps for a version and
// edits as the version changes. A deleted version keeps its card, without links.
func versionCard(envelope storedEnvelope, version VersionPayload, deleted bool) message {
	event := envelope.Event
	actor := envelope.Actor
	msg := message{
		title:            fmt.Sprintf("%s %s", envelope.App.Name, version.Version),
		description:      version.Changelog,
		descriptionLabel: "Changelog",
		artifacts:        version.Artifacts,
		linkFiles:        !deleted,
		color:            colorGray,
		timestamp:        envelope.OccurredAt,
	}
	if version.Channel != "" {
		msg.title += fmt.Sprintf(" (%s)", version.Channel)
	}
	switch {
	case deleted:
		msg.title += " deleted"
		msg.color = colorOrange
		// Found gone on delivery of an event that did not delete it: who did and when is unknown.
		if event != EventVersionDeleted && envelope.source != EventVersionDeleted {
			actor = nil
			msg.timestamp = time.Time{}
		}
		event = EventVersionDeleted
	case version.Published:
		msg.color = colorGreen
	}
	msg.footer = footerText(event, actor)
	msg.fields = append(msg.fields,
		messageField{name: "Published", value: yesNo(version.Published), inline: true},
		messageField{name: "Critical", value: yesNo(version.Critical), inline: true},
	)
	if version.RolloutPercent < 100 {
		msg.fields = append(msg.fields, messageField{name: "Rollout", value: fmt.Sprintf("%d%%", version.RolloutPercent), inline: true})
	}
	return msg
}

func artifactLabel(artifact ArtifactPayload) string {
	return strings.TrimSpace(fmt.Sprintf("%s/%s %s", artifact.Platform, artifact.Arch, artifact.Package))
}

// linkTarget returns the artifact link only when it is an http(s) URL: anything else is
// shown as a plain label rather than handed to the receiver as a link.
func linkTarget(raw string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", false
	}
	return raw, true
}

var (
	discordMarkdown = strings.NewReplacer(
		`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`,
		"[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
	)
	discordURLEscape = strings.NewReplacer("(", "%28", ")", "%29", " ", "%20", "<", "%3C", ">", "%3E")
	slackURLEscape   = strings.NewReplacer("&", "&amp;", "<", "%3C", ">", "%3E", "|", "%7C", " ", "%20")
)

func discordArtifactLines(msg message) []string {
	lines := make([]string, 0, len(msg.artifacts))
	for _, artifact := range msg.artifacts {
		label := discordMarkdown.Replace(artifactLabel(artifact))
		if target, ok := linkTarget(artifact.Link); ok && msg.linkFiles {
			lines = append(lines, "["+label+"]("+discordURLEscape.Replace(target)+")")
			continue
		}
		lines = append(lines, label)
	}
	return lines
}

func slackArtifactLines(msg message) []string {
	lines := make([]string, 0, len(msg.artifacts))
	for _, artifact := range msg.artifacts {
		label := escapeSlack(artifactLabel(artifact))
		if target, ok := linkTarget(artifact.Link); ok && msg.linkFiles {
			lines = append(lines, "<"+slackURLEscape.Replace(target)+"|"+label+">")
			continue
		}
		lines = append(lines, label)
	}
	return lines
}

// fitLines joins whole lines within limit runes and maxLines lines. What does not fit is
// counted in a final "+N more" line: a link cut in half would point somewhere else.
func fitLines(lines []string, limit, maxLines int) string {
	var b strings.Builder
	used, kept := 0, 0
	for i, line := range lines {
		if i == maxLines {
			break
		}
		cost := utf8.RuneCountInString(line)
		if kept > 0 {
			cost++
		}
		reserve := 0
		if rest := len(lines) - i - 1; rest > 0 {
			reserve = len(fmt.Sprintf("\n+%d more", rest))
		}
		if used+cost+reserve > limit {
			break
		}
		if kept > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
		used += cost
		kept++
	}
	if rest := len(lines) - kept; rest > 0 {
		if kept > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "+%d more", rest)
	}
	return b.String()
}

type discordPayload struct {
	Username        string                 `json:"username,omitempty"`
	AllowedMentions discordAllowedMentions `json:"allowed_mentions"`
	Embeds          []discordEmbed         `json:"embeds"`
}

type discordAllowedMentions struct {
	Parse []string `json:"parse"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields,omitempty"`
	Footer      discordFooter  `json:"footer"`
	Timestamp   string         `json:"timestamp,omitempty"`
}

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type discordFooter struct {
	Text string `json:"text"`
}

// Mentions are never parsed: changelogs and crash reasons come from outside and
// must not be able to ping @everyone.
func discordMessage(msg message) discordPayload {
	embed := discordEmbed{
		Title:       truncate(msg.title, maxTitle),
		Description: description(msg, maxDescription, truncate),
		Color:       msg.color,
		Footer:      discordFooter{Text: truncate(msg.footer, maxTitle)},
	}
	if !msg.timestamp.IsZero() {
		embed.Timestamp = msg.timestamp.UTC().Format(time.RFC3339)
	}
	for _, field := range msg.fields {
		embed.Fields = append(embed.Fields, discordField{
			Name:   field.name,
			Value:  truncate(orDash(field.value), maxFieldValue),
			Inline: field.inline,
		})
	}
	if len(msg.artifacts) > 0 {
		embed.Fields = append(embed.Fields, discordField{
			Name:  "Artifacts",
			Value: fitLines(discordArtifactLines(msg), maxFieldValue, maxArtifactLines),
		})
	}
	return discordPayload{
		Username:        "faynoSync",
		AllowedMentions: discordAllowedMentions{Parse: []string{}},
		Embeds:          []discordEmbed{embed},
	}
}

type slackPayload struct {
	Text   string           `json:"text"`
	Blocks []map[string]any `json:"blocks"`
}

const slackArtifactsHeading = "*Artifacts*\n"

// slackMessage lays the card out as header, fields in two columns, a divider, then artifacts
// and the description under bold headings, and a small footer with the event time.
func slackMessage(msg message) slackPayload {
	title := truncate(msg.title, maxTitle)
	blocks := []map[string]any{
		{"type": "header", "text": map[string]any{"type": "plain_text", "text": title, "emoji": false}},
	}

	if len(msg.fields) > 0 {
		fields := make([]map[string]any, 0, len(msg.fields))
		for _, field := range msg.fields {
			text := fmt.Sprintf("*%s*\n%s", field.name, slackTruncate(orDash(field.value), maxFieldValue))
			fields = append(fields, map[string]any{"type": "mrkdwn", "text": text})
		}
		blocks = append(blocks, map[string]any{"type": "section", "fields": fields})
	}

	var body []map[string]any
	if len(msg.artifacts) > 0 {
		links := slackArtifactLines(msg)
		for i := range links {
			links[i] = "• " + links[i]
		}
		lines := fitLines(links, slackSectionLimit-utf8.RuneCountInString(slackArtifactsHeading), maxArtifactLines)
		body = append(body, slackSection(slackArtifactsHeading+lines))
	}
	heading := ""
	if msg.descriptionLabel != "" {
		heading = "*" + msg.descriptionLabel + "*\n"
	}
	if text := description(msg, slackSectionLimit-utf8.RuneCountInString(heading), slackTruncate); text != "" {
		body = append(body, slackSection(heading+text))
	}
	if len(body) > 0 && len(msg.fields) > 0 {
		blocks = append(blocks, map[string]any{"type": "divider"})
	}
	blocks = append(blocks, body...)

	footer := escapeSlack(msg.footer)
	if !msg.timestamp.IsZero() {
		footer += " · " + slackDate(msg.timestamp)
	}
	blocks = append(blocks, map[string]any{
		"type":     "context",
		"elements": []map[string]any{{"type": "mrkdwn", "text": footer}},
	})

	return slackPayload{Text: escapeSlack(title), Blocks: blocks}
}

func slackSection(text string) map[string]any {
	return map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": text}}
}

// slackDate is shown in each reader's own time zone; the text after | is for clients that
// cannot format it.
func slackDate(t time.Time) string {
	return fmt.Sprintf("<!date^%d^{date_short_pretty} at {time}|%s>", t.Unix(), t.UTC().Format("2006-01-02 15:04 UTC"))
}

func description(msg message, limit int, fit func(string, int) string) string {
	text := strings.TrimSpace(msg.description)
	if text == "" {
		return ""
	}
	if !msg.code {
		return fit(text, limit)
	}
	text = strings.ReplaceAll(text, "```", "'''")
	return "```\n" + fit(text, limit-8) + "\n```"
}

// Slack treats <...> as links and mentions (<!channel>), so text from outside is escaped.
func escapeSlack(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	return strings.ReplaceAll(s, ">", "&gt;")
}

// slackTruncate escapes before cutting, so the limit holds for the text Slack counts,
// and drops an entity the cut would split.
func slackTruncate(s string, limit int) string {
	escaped := escapeSlack(s)
	if utf8.RuneCountInString(escaped) <= limit {
		return escaped
	}
	runes := []rune(escaped)[:limit-1]
	if amp := lastIndexRune(runes, '&'); amp >= 0 && lastIndexRune(runes[amp:], ';') < 0 {
		runes = runes[:amp]
	}
	return string(runes) + "…"
}

func lastIndexRune(runes []rune, r rune) int {
	for i := len(runes) - 1; i >= 0; i-- {
		if runes[i] == r {
			return i
		}
	}
	return -1
}

func truncate(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	runes := []rune(s)
	return string(runes[:limit-1]) + "…"
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

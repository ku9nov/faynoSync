package webhooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

// sendError carries how a failed send is retried, for the attempt log.
type sendError struct {
	err        error
	status     int
	snippet    string
	retryable  bool
	retryAfter time.Duration
}

func (e *sendError) Error() string { return e.err.Error() }
func (e *sendError) Unwrap() error { return e.err }

func permanentError(err error) error { return &sendError{err: err} }
func retryableError(err error) error { return &sendError{err: err, retryable: true} }

// discordMessenger posts through the webhook URL itself: ?wait=true makes Discord answer with
// the message, whose id the edits go to. Both go through the SSRF-checked client.
type discordMessenger struct {
	client *http.Client
	url    string
	status int
}

func (m *discordMessenger) statusCode() int { return m.status }

func (m *discordMessenger) complete(state messageState) bool {
	return isSnowflake(state.MessageID)
}

func (m *discordMessenger) post(ctx context.Context, msg message) (messageState, error) {
	target, err := discordTarget(m.url, "", true)
	if err != nil {
		return messageState{}, err
	}
	body, err := marshalJSON(discordMessage(msg))
	if err != nil {
		return messageState{}, permanentError(err)
	}
	response, err := m.send(ctx, http.MethodPost, target, body)
	if err != nil {
		return messageState{}, err
	}

	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response, &created); err != nil || !isSnowflake(created.ID) {
		logrus.Debugf("Discord webhook answered %d without a message id", m.status)
		return messageState{}, nil
	}
	logrus.Debugf("Discord message %s posted", created.ID)
	return messageState{MessageID: created.ID, Target: discordWebhookOf(m.url)}, nil
}

func (m *discordMessenger) update(ctx context.Context, state messageState, msg message) error {
	// The URL now points at another webhook or thread, which cannot edit the message.
	if state.Target != discordWebhookOf(m.url) {
		return errMessageGone
	}
	target, err := discordTarget(m.url, state.MessageID, false)
	if err != nil {
		return err
	}
	payload := discordMessage(msg)
	payload.Username = ""
	body, err := marshalJSON(payload)
	if err != nil {
		return permanentError(err)
	}
	_, err = m.send(ctx, http.MethodPatch, target, body)
	var failed *sendError
	if errors.As(err, &failed) && failed.status == http.StatusNotFound {
		return errMessageGone
	}
	if err != nil {
		return err
	}
	logrus.Debugf("Discord message %s updated", state.MessageID)
	return nil
}

func (m *discordMessenger) send(ctx context.Context, method, target string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, permanentError(fmt.Errorf("%w: %v", ErrInvalidURL, redactURL(err)))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, &sendError{err: redactURL(err), retryable: !errors.Is(err, ErrBlockedAddress)}
	}
	defer resp.Body.Close()

	m.status = resp.StatusCode
	response, _ := io.ReadAll(io.LimitReader(resp.Body, drainLimit))
	success, retryable := classifyStatus(resp.StatusCode)
	if success {
		return response, nil
	}

	failed := &sendError{
		status:     resp.StatusCode,
		snippet:    string(bytes.ToValidUTF8(response[:min(len(response), snippetLimit)], []byte("?"))),
		retryable:  retryable,
		retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		failed.err = fmt.Errorf("redirects are not followed (status %d)", resp.StatusCode)
	} else {
		failed.err = fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil, failed
}

// discordTarget keeps the query of the stored URL, such as thread_id, which the edit needs too.
func discordTarget(raw, messageID string, wait bool) (string, error) {
	target, err := url.Parse(raw)
	if err != nil {
		return "", permanentError(fmt.Errorf("%w: %v", ErrInvalidURL, redactURL(err)))
	}
	if messageID != "" {
		target = target.JoinPath("messages", messageID)
	}
	query := target.Query()
	if wait {
		query.Set("wait", "true")
	}
	target.RawQuery = query.Encode()
	return target.String(), nil
}

// discordWebhookOf names the webhook and thread a message belongs to: the URL without its
// last segment, the token, so a new token for the same webhook keeps editing the card.
func discordWebhookOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	path := strings.TrimSuffix(parsed.EscapedPath(), "/")
	if i := strings.LastIndex(path, "/"); i >= 0 {
		path = path[:i]
	}
	target := strings.ToLower(parsed.Host) + path
	if thread := parsed.Query().Get("thread_id"); thread != "" {
		target += "?thread_id=" + url.QueryEscape(thread)
	}
	return target
}

func isSnowflake(id string) bool {
	if id == "" || len(id) > 20 {
		return false
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

package webhooks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"time"

	"github.com/sirupsen/logrus"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const (
	pollInterval    = 5 * time.Second
	workerCount     = 4
	leaseDuration   = 60 * time.Second
	maxRetryAfter   = time.Hour
	snippetLimit    = 512
	drainLimit      = 64 << 10
	maxLoggedError  = 500
	userAgent       = "faynoSync-Webhook/1"
	statusOperation = 15 * time.Second
)

// The first attempt is immediate; each entry is the wait before the next one.
var retryDelays = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, time.Hour, 6 * time.Hour}

var maxAttempts = len(retryDelays) + 1

func (s *service) run(ctx context.Context) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	slots := make(chan struct{}, workerCount)
	for {
		s.drain(ctx, slots)
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-ticker.C:
		}
	}
}

func (s *service) drain(ctx context.Context, slots chan struct{}) {
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		delivery, err := claimDelivery(ctx, s.db, time.Now().UTC())
		if err != nil || delivery == nil {
			<-slots
			if err != nil {
				logrus.Debugf("Webhook dispatcher failed to claim a delivery: %v", err)
			}
			return
		}
		go func() {
			defer func() { <-slots }()
			s.process(ctx, delivery)
		}()
	}
}

// A delivery whose lease ran out belongs to a worker that died mid-send; it is sent again
// with the same delivery_id, which is what makes delivery at-least-once.
func claimDelivery(ctx context.Context, db *mongo.Database, now time.Time) (*Delivery, error) {
	filter := bson.M{"$or": []bson.M{
		{"status": StatusPending, "next_attempt_at": bson.M{"$lte": now}},
		{"status": StatusDelivering, "lease_until": bson.M{"$lte": now}},
	}}
	update := bson.M{
		"$set": bson.M{"status": StatusDelivering, "lease_until": now.Add(leaseDuration)},
		"$inc": bson.M{"attempts": 1},
	}
	var delivery Delivery
	err := db.Collection(deliveriesCollection).FindOneAndUpdate(ctx, filter, update,
		options.FindOneAndUpdate().
			SetSort(bson.D{{Key: "next_attempt_at", Value: 1}}).
			SetReturnDocument(options.After),
	).Decode(&delivery)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &delivery, nil
}

func (s *service) process(ctx context.Context, delivery *Delivery) {
	opCtx, cancel := context.WithTimeout(ctx, statusOperation)
	hook, err := GetWebhook(opCtx, s.db, delivery.WebhookID)
	cancel()
	if errors.Is(err, ErrWebhookNotFound) {
		if _, err := s.db.Collection(deliveriesCollection).DeleteOne(ctx, bson.M{"_id": delivery.ID}); err != nil {
			logrus.Debugf("Failed to drop delivery %s of a deleted webhook: %v", delivery.ID.Hex(), err)
		}
		return
	}
	if err != nil {
		logrus.Debugf("Failed to load webhook %s for delivery %s: %v", delivery.WebhookID.Hex(), delivery.ID.Hex(), err)
		// The claim already counted this attempt; recording it keeps the log in step with
		// the counter and puts the delivery on the normal backoff instead of the lease.
		failed := attemptResult{
			log:       Attempt{At: time.Now().UTC(), Error: truncate("failed to load webhook: "+err.Error(), maxLoggedError)},
			retryable: true,
		}
		s.record(ctx, &Webhook{ID: delivery.WebhookID}, delivery, failed)
		return
	}

	var result attemptResult
	if !hook.Enabled {
		result = attemptResult{log: Attempt{At: time.Now().UTC(), Error: "webhook is disabled"}}
	} else {
		result = attempt(ctx, defaultClient, hook, delivery)
	}
	s.record(ctx, hook, delivery, result)
}

type attemptResult struct {
	log        Attempt
	success    bool
	retryable  bool
	retryAfter time.Duration
}

func attempt(ctx context.Context, client *http.Client, hook *Webhook, delivery *Delivery) attemptResult {
	started := time.Now().UTC()
	result := attemptResult{log: Attempt{At: started}}
	fail := func(err error, retryable bool) attemptResult {
		result.log.Error = truncate(err.Error(), maxLoggedError)
		result.log.DurationMs = time.Since(started).Milliseconds()
		result.retryable = retryable
		return result
	}

	body, err := renderBody(hook.Format, delivery.Payload)
	if err != nil {
		return fail(err, false)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hook.URL, bytes.NewReader(body))
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrInvalidURL, err), false)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if hook.Format == FormatGeneric {
		timestamp := time.Now().Unix()
		req.Header.Set(HeaderEvent, delivery.Event)
		req.Header.Set(HeaderDelivery, delivery.ID.Hex())
		req.Header.Set(HeaderTimestamp, strconv.FormatInt(timestamp, 10))
		if hook.Secret != "" {
			req.Header.Set(HeaderSignature, Sign(hook.Secret, timestamp, body))
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return fail(err, !errors.Is(err, ErrBlockedAddress))
	}
	defer resp.Body.Close()

	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, snippetLimit))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drainLimit))

	result.log.StatusCode = resp.StatusCode
	result.log.DurationMs = time.Since(started).Milliseconds()
	result.success, result.retryable = classifyStatus(resp.StatusCode)
	if result.success {
		return result
	}
	result.log.ResponseSnippet = string(bytes.ToValidUTF8(snippet, []byte("?")))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		result.log.Error = fmt.Sprintf("redirects are not followed (status %d)", resp.StatusCode)
	} else {
		result.log.Error = fmt.Sprintf("unexpected status %d", resp.StatusCode)
	}
	result.retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
	return result
}

func classifyStatus(status int) (success, retryable bool) {
	switch {
	case status >= 200 && status < 300:
		return true, false
	case status == http.StatusRequestTimeout, status == http.StatusTooEarly, status == http.StatusTooManyRequests, status >= 500:
		return false, true
	}
	return false, false
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseFloat(value, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		return time.Duration(seconds * float64(time.Second))
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

// nextDelay returns the wait after the given attempt number (1-based), with ±10% jitter
// so a receiver that comes back is not hit by every queued delivery at once.
func nextDelay(attempts int, retryAfter time.Duration) time.Duration {
	index := attempts - 1
	if index < 0 {
		index = 0
	}
	if index >= len(retryDelays) {
		index = len(retryDelays) - 1
	}
	delay := retryDelays[index]
	delay += time.Duration((rand.Float64()*0.2 - 0.1) * float64(delay))
	if retryAfter > maxRetryAfter {
		retryAfter = maxRetryAfter
	}
	if retryAfter > delay {
		delay = retryAfter
	}
	return delay
}

func (s *service) record(ctx context.Context, hook *Webhook, delivery *Delivery, result attemptResult) {
	now := time.Now().UTC()
	set := bson.M{}
	unset := bson.M{"lease_until": ""}
	lastStatus := StatusFailed

	switch {
	case result.success:
		lastStatus = StatusSucceeded
		set["status"] = StatusSucceeded
	case result.retryable && delivery.Attempts < maxAttempts:
		lastStatus = statusRetrying
		set["status"] = StatusPending
		set["next_attempt_at"] = now.Add(nextDelay(delivery.Attempts, result.retryAfter))
	default:
		set["status"] = StatusFailed
	}
	if set["status"] != StatusPending {
		set["finished_at"] = now
		set["expire_at"] = now.Add(deliveryRetention)
		unset["next_attempt_at"] = ""
	}

	opCtx, cancel := context.WithTimeout(ctx, statusOperation)
	defer cancel()

	// The attempts guard keeps a worker whose lease expired from overwriting the
	// outcome of the worker that reclaimed the delivery.
	updated, err := s.db.Collection(deliveriesCollection).UpdateOne(opCtx,
		bson.M{"_id": delivery.ID, "status": StatusDelivering, "attempts": delivery.Attempts},
		bson.M{"$set": set, "$unset": unset, "$push": bson.M{"attempt_log": result.log}},
	)
	if err != nil {
		logrus.Debugf("Failed to record attempt %d of delivery %s: %v", delivery.Attempts, delivery.ID.Hex(), err)
		return
	}
	if updated.MatchedCount == 0 {
		logrus.Debugf("Delivery %s was reclaimed before attempt %d was recorded", delivery.ID.Hex(), delivery.Attempts)
		return
	}
	logrus.Debugf("Webhook %s delivery %s (%s) attempt %d: %s %s", hook.ID.Hex(), delivery.ID.Hex(), delivery.Event, delivery.Attempts, lastStatus, result.log.Error)
	setLastDelivery(opCtx, s.db, hook.ID, lastStatus, result.log)
}

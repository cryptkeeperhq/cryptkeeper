package webhooks

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
)

// SupportedEvents lists all standard enterprise lifecycle events subscribers can filter on.
var SupportedEvents = []string{
	"key.created",
	"key.rotated",
	"key.state_changed",
	"key.destroyed",
	"key.tags_updated",
	"cert.issued",
	"cert.revoked",
	"cert.expiring",
	"cert.tags_updated",
	"secret.written",
	"secret.deleted",
	"quorum.requested",
	"quorum.executed",
	"*",
}

// EventPayload is the standardized JSON envelope sent to webhook subscribers.
type EventPayload struct {
	ID        string                 `json:"id"`
	Event     string                 `json:"event"`
	Timestamp string                 `json:"timestamp"`
	Actor     string                 `json:"actor"`
	Resource  string                 `json:"resource"`
	Tags      map[string]string      `json:"tags,omitempty"`
	Data      map[string]interface{} `json:"data,omitempty"`
}

// Dispatcher manages PostgreSQL-backed webhook subscriptions and HMAC-SHA256 signed delivery.
type Dispatcher struct {
	db     *pg.DB
	client *http.Client
}

func NewDispatcher(db *pg.DB) *Dispatcher {
	return &Dispatcher{
		db:     db,
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

// SignPayload computes the standard HMAC-SHA256 signature header ("sha256=<hex>").
func SignPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func matchesEvent(subEvents []string, event string) bool {
	for _, e := range subEvents {
		if e == "*" || strings.EqualFold(e, event) {
			return true
		}
		if strings.HasSuffix(e, ".*") && strings.HasPrefix(event, strings.TrimSuffix(e, "*")) {
			return true
		}
	}
	return false
}

// Dispatch fans out an event asynchronously to all enabled matching subscriptions.
func (d *Dispatcher) Dispatch(event, resource, actor string, tags map[string]string, data map[string]interface{}) {
	if d == nil || d.db == nil {
		return
	}
	go func() {
		var subs []models.WebhookSubscription
		if err := d.db.Model(&subs).Where("enabled = true").Select(); err != nil {
			return
		}
		for _, sub := range subs {
			if !matchesEvent(sub.Events, event) {
				continue
			}
			_ = d.deliverOne(&sub, event, resource, actor, tags, data)
		}
	}()
}

// SendTest synchronously dispatches a synthetic test event to a single subscription and returns the delivery record.
func (d *Dispatcher) SendTest(subID, actor string) (*models.WebhookDelivery, error) {
	var sub models.WebhookSubscription
	if err := d.db.Model(&sub).Where("id = ?", subID).First(); err != nil {
		return nil, fmt.Errorf("webhook subscription not found")
	}
	return d.deliverOne(&sub, "webhook.test", "system/webhook/"+sub.Name, actor, map[string]string{
		"env":   "test",
		"owner": actor,
	}, map[string]interface{}{
		"message": "CryptKeeper HMAC-SHA256 signed webhook test event",
	}), nil
}

func (d *Dispatcher) deliverOne(sub *models.WebhookSubscription, event, resource, actor string, tags map[string]string, data map[string]interface{}) *models.WebhookDelivery {
	deliveryID := uuid.New().String()
	payload := EventPayload{
		ID:        deliveryID,
		Event:     event,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Actor:     actor,
		Resource:  resource,
		Tags:      tags,
		Data:      data,
	}
	body, _ := json.Marshal(payload)

	start := time.Now()
	req, err := http.NewRequest(http.MethodPost, sub.URL, bytes.NewReader(body))
	var statusCode int
	var errMsg string
	success := false

	if err != nil {
		errMsg = err.Error()
	} else {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "CryptKeeper-Webhooks/2.0")
		req.Header.Set("X-CryptKeeper-Event", event)
		req.Header.Set("X-CryptKeeper-Delivery", deliveryID)
		if sub.SigningKey != "" {
			req.Header.Set("X-CryptKeeper-Signature", SignPayload(sub.SigningKey, body))
		}
		for k, v := range sub.Headers {
			req.Header.Set(k, v)
		}
		resp, reqErr := d.client.Do(req)
		if reqErr != nil {
			errMsg = reqErr.Error()
		} else {
			statusCode = resp.StatusCode
			resp.Body.Close()
			success = statusCode >= 200 && statusCode < 300
			if !success {
				errMsg = fmt.Sprintf("HTTP %d", statusCode)
			}
		}
	}

	now := time.Now().UTC()
	rec := &models.WebhookDelivery{
		ID:             deliveryID,
		SubscriptionID: sub.ID,
		Subscription:   sub.Name,
		Event:          event,
		Resource:       resource,
		StatusCode:     statusCode,
		Success:        success,
		Error:          errMsg,
		DurationMs:     time.Since(start).Milliseconds(),
		CreatedAt:      now,
	}
	_, _ = d.db.Model(rec).Insert()
	_, _ = d.db.Model((*models.WebhookSubscription)(nil)).
		Set("last_sent_at = ?, last_status = ?", now, statusCode).
		Where("id = ?", sub.ID).
		Update()
	return rec
}

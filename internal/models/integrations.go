package models

import "time"

// WebhookSubscription configures an HMAC-SHA256 signed event webhook for
// enterprise workflow automation (ServiceNow, Jira, Slack, PagerDuty, n8n, etc.).
type WebhookSubscription struct {
	ID          string            `pg:",pk" json:"id"`
	Name        string            `pg:",unique,notnull" json:"name"`
	URL         string            `pg:",notnull" json:"url"`
	Events      []string          `pg:",type:jsonb" json:"events"` // e.g. ["key.created","cert.issued","*"]
	SecretHash  string            `json:"-"`                       // Encrypted or hashed signing secret
	SigningKey  string            `json:"-"`                       // Raw/encrypted HMAC-SHA256 secret (never returned in GET)
	Headers     map[string]string `pg:",type:jsonb" json:"headers,omitempty"`
	Enabled     bool              `pg:",use_zero" json:"enabled"`
	CreatedBy   string            `json:"created_by"`
	CreatedAt   time.Time         `json:"created_at"`
	LastSentAt  *time.Time        `json:"last_sent_at,omitempty"`
	LastStatus  int               `json:"last_status,omitempty"`
}

// WebhookDelivery records each webhook dispatch attempt for observability and audit.
type WebhookDelivery struct {
	ID             string    `pg:",pk" json:"id"`
	SubscriptionID string    `pg:",notnull" json:"subscription_id"`
	Subscription   string    `json:"subscription_name"`
	Event          string    `pg:",notnull" json:"event"`
	Resource       string    `json:"resource"`
	StatusCode     int       `json:"status_code"`
	Success        bool      `pg:",use_zero" json:"success"`
	Error          string    `json:"error,omitempty"`
	DurationMs     int64     `json:"duration_ms"`
	CreatedAt      time.Time `json:"created_at"`
}

package siem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

// OCSFEvent follows Open Cybersecurity Schema Framework (OCSF) v1.1 API Activity (class_uid 6003),
// natively ingestible by AWS Security Lake, Splunk, Datadog, Microsoft Sentinel, and CrowdStrike.
type OCSFEvent struct {
	ClassUID    int                    `json:"class_uid"`
	ClassName   string                 `json:"class_name"`
	CategoryUID int                    `json:"category_uid"`
	Category    string                 `json:"category_name"`
	ActivityID  int                    `json:"activity_id"`
	Activity    string                 `json:"activity_name"`
	SeverityID  int                    `json:"severity_id"`
	Severity    string                 `json:"severity"`
	Time        int64                  `json:"time"` // Unix epoch milliseconds
	Message     string                 `json:"message"`
	Metadata    map[string]interface{} `json:"metadata"`
	Actor       map[string]interface{} `json:"actor"`
	API         map[string]interface{} `json:"api"`
	Resources   []map[string]string    `json:"resources"`
	Unmapped    map[string]interface{} `json:"unmapped"`
}

func severityForOp(op string) (int, string, int) {
	u := strings.ToUpper(op)
	switch {
	case strings.Contains(u, "DESTROY") || strings.Contains(u, "REVOKE") || strings.Contains(u, "SEAL") || strings.Contains(u, "COMPROMISE"):
		return 4, "High", 8 // OCSF High (4), CEF 8
	case strings.Contains(u, "ROTATE") || strings.Contains(u, "DELETE") || strings.Contains(u, "QUORUM") || strings.Contains(u, "RBAC"):
		return 3, "Medium", 5 // OCSF Medium (3), CEF 5
	default:
		return 1, "Informational", 2 // OCSF Informational (1), CEF 2
	}
}

func activityIDForOp(op string) int {
	u := strings.ToUpper(op)
	switch {
	case strings.Contains(u, "CREATE") || strings.Contains(u, "ISSUE"):
		return 1 // Create
	case strings.Contains(u, "READ") || strings.Contains(u, "VIEW"):
		return 2 // Read
	case strings.Contains(u, "UPDATE") || strings.Contains(u, "ROTATE") || strings.Contains(u, "STATE"):
		return 3 // Update
	case strings.Contains(u, "DELETE") || strings.Contains(u, "DESTROY") || strings.Contains(u, "REVOKE"):
		return 4 // Delete
	default:
		return 99 // Other
	}
}

// ToOCSF converts a CryptKeeper WAL audit entry into an OCSF 1.1 API Activity event.
func ToOCSF(e wal.EntrySummary) OCSFEvent {
	sevID, sevName, _ := severityForOp(e.Op)
	actor := e.Actor
	if actor == "" {
		actor = "system"
	}
	return OCSFEvent{
		ClassUID:    6003,
		ClassName:   "API Activity",
		CategoryUID: 6,
		Category:    "Application Activity",
		ActivityID:  activityIDForOp(e.Op),
		Activity:    e.Op,
		SeverityID:  sevID,
		Severity:    sevName,
		Time:        e.Timestamp.UTC().UnixMilli(),
		Message:     fmt.Sprintf("%s on %s by %s (WAL LSN #%d)", e.Op, e.Resource, actor, e.LSN),
		Metadata: map[string]interface{}{
			"version": "1.1.0",
			"product": map[string]string{
				"name":        "CryptKeeper",
				"vendor_name": "CryptKeeper",
				"version":     "2.0",
			},
			"uid": fmt.Sprintf("wal-lsn-%d", e.LSN),
		},
		Actor: map[string]interface{}{
			"user": map[string]string{
				"name": actor,
			},
		},
		API: map[string]interface{}{
			"operation": e.Op,
			"service":   map[string]string{"name": "cryptkeeper"},
		},
		Resources: []map[string]string{
			{"uid": e.Resource, "type": strings.Split(e.Resource, "/")[0]},
		},
		Unmapped: map[string]interface{}{
			"wal_lsn":     e.LSN,
			"sha256_hash": e.Hash,
			"node_id":     e.NodeID,
		},
	}
}

func escapeCEF(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// ToCEF formats a CryptKeeper WAL audit entry in Common Event Format (CEF:0)
// for QRadar, ArcSight, Splunk, and Syslog SIEM collectors.
func ToCEF(e wal.EntrySummary) string {
	_, _, cefSev := severityForOp(e.Op)
	actor := e.Actor
	if actor == "" {
		actor = "system"
	}
	return fmt.Sprintf(
		"CEF:0|CryptKeeper|CryptKeeper|2.0|%s|%s|%d|rt=%d suser=%s cs1=%s cs1Label=Resource cs2=%s cs2Label=WALHash cn1=%d cn1Label=WALLSN",
		escapeCEF(e.Op),
		escapeCEF(e.Op),
		cefSev,
		e.Timestamp.UTC().UnixMilli(),
		escapeCEF(actor),
		escapeCEF(e.Resource),
		escapeCEF(e.Hash),
		e.LSN,
	)
}

// SinkConfig controls real-time HTTP SIEM log streaming (Splunk HEC, Datadog, Sentinel, Cribl).
type SinkConfig struct {
	Enabled     bool   `json:"enabled"`
	Format      string `json:"format"`       // "ocsf", "cef", "json"
	EndpointURL string `json:"endpoint_url"` // e.g. https://splunk:8088/services/collector/event
	AuthHeader  string `json:"auth_header,omitempty"`
}

// Streamer forwards audit events asynchronously to a configured SIEM HTTP sink.
type Streamer struct {
	mu     sync.RWMutex
	cfg    SinkConfig
	client *http.Client
}

var GlobalStreamer = &Streamer{
	cfg:    SinkConfig{Format: "ocsf"},
	client: &http.Client{Timeout: 8 * time.Second},
}

func (s *Streamer) SetConfig(cfg SinkConfig) {
	if cfg.Format == "" {
		cfg.Format = "ocsf"
	}
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Streamer) GetConfig() SinkConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Streamer) ForwardAsync(e wal.EntrySummary) {
	cfg := s.GetConfig()
	if !cfg.Enabled || cfg.EndpointURL == "" {
		return
	}
	go func() {
		var body []byte
		contentType := "application/json"
		switch strings.ToLower(cfg.Format) {
		case "cef":
			body = []byte(ToCEF(e) + "\n")
			contentType = "text/plain"
		case "json":
			body, _ = json.Marshal(e)
		default:
			body, _ = json.Marshal(ToOCSF(e))
		}
		req, err := http.NewRequest(http.MethodPost, cfg.EndpointURL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", contentType)
		if cfg.AuthHeader != "" {
			req.Header.Set("Authorization", cfg.AuthHeader)
		}
		resp, err := s.client.Do(req)
		if err == nil && resp != nil {
			resp.Body.Close()
		}
	}()
}

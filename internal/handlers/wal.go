package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kmip"
	"github.com/cryptkeeperhq/cryptkeeper/internal/wal"
)

func (h *Handler) GetKMIPStatus(w http.ResponseWriter, r *http.Request) {
	if h.KMIP == nil {
		respondWithJSON(w, kmip.ServerStatus{Enabled: false})
		return
	}
	respondWithJSON(w, h.KMIP.Status())
}

func (h *Handler) GetWALStatus(w http.ResponseWriter, r *http.Request) {
	if h.WAL == nil {
		respondWithJSON(w, wal.Status{Enabled: false})
		return
	}
	respondWithJSON(w, h.WAL.Status())
}

// GetWALAnchor returns an HMAC-authenticated HeadAnchor snapshot of the WAL tip
// so external monitoring, S3 Object Lock, or SIEM jobs can archive it and detect tail truncation.
func (h *Handler) GetWALAnchor(w http.ResponseWriter, r *http.Request) {
	if h.WAL == nil {
		http.Error(w, "WAL is not enabled", http.StatusServiceUnavailable)
		return
	}
	respondWithJSON(w, h.WAL.CurrentAnchor())
}

func (h *Handler) VerifyWAL(w http.ResponseWriter, r *http.Request) {
	if h.WAL == nil {
		http.Error(w, "WAL is not enabled", http.StatusServiceUnavailable)
		return
	}
	var body struct {
		ExpectedMinLSN uint64 `json:"expected_min_lsn"`
		ExpectedHash   string `json:"expected_hash"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	respondWithJSON(w, h.WAL.VerifyWithAnchor(body.ExpectedMinLSN, body.ExpectedHash))
}

// recordWAL appends a mutation to the WAL if enabled, logs any failure loudly,
// and returns the error when WAL_FAIL_CLOSED=true so callers can abort the mutation.
func (h *Handler) recordWAL(op, resource, actor string, payload map[string]interface{}) error {
	if h.WAL == nil {
		return nil
	}
	if _, err := h.WAL.Append(op, resource, actor, payload); err != nil {
		if h.Config.Logger != nil {
			h.Config.Logger.Error("WAL append failed", "op", op, "resource", resource, "fail_closed", h.Config.WAL.FailClosed, "error", err)
		}
		if h.Config.WAL.FailClosed {
			return err
		}
	}
	return nil
}

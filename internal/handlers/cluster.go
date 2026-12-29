package handlers

import (
	"net/http"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/cluster"
	"github.com/go-pg/pg/v10"
)

// Healthz is the Kubernetes livenessProbe endpoint (unauthenticated).
func (h *Handler) Healthz(w http.ResponseWriter, r *http.Request) {
	respondWithJSON(w, map[string]interface{}{
		"status": "ok",
		"time":   time.Now().UTC(),
	})
}

// Readyz is the Kubernetes readinessProbe endpoint (checks DB connectivity & WAL).
func (h *Handler) Readyz(w http.ResponseWriter, r *http.Request) {
	var one int
	if _, err := h.DB.QueryOne(pg.Scan(&one), "SELECT 1"); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		respondWithJSON(w, map[string]interface{}{
			"status": "not_ready",
			"error":  "database unreachable: " + err.Error(),
		})
		return
	}

	resp := map[string]interface{}{
		"status": "ready",
		"db":     "ok",
	}
	if h.WAL != nil {
		resp["wal_lsn"] = h.WAL.Status().CurrentLSN
	}
	if h.Cluster != nil {
		resp["node_id"] = h.Cluster.NodeID()
		resp["is_leader"] = h.Cluster.IsLeader()
	}
	respondWithJSON(w, resp)
}

// GetClusterStatus returns live multi-node topology, leader election state, and node heartbeats.
func (h *Handler) GetClusterStatus(w http.ResponseWriter, r *http.Request) {
	if h.Cluster == nil {
		respondWithJSON(w, cluster.Status{Mode: "standalone", NodeCount: 1, HealthyCnt: 1})
		return
	}
	respondWithJSON(w, h.Cluster.Status())
}

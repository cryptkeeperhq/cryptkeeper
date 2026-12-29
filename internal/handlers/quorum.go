package handlers

import (
	"fmt"
	"net/http"
	"time"

	"github.com/cryptkeeperhq/cryptkeeper/internal/kms"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func (h *Handler) ListQuorumRequests(w http.ResponseWriter, r *http.Request) {
	var list []models.QuorumRequest
	if err := h.DB.Model(&list).Order("created_at DESC").Select(); err != nil {
		respondWithError(w, err)
		return
	}
	if list == nil {
		list = []models.QuorumRequest{}
	}
	respondWithJSON(w, list)
}

func (h *Handler) CreateQuorumRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action       string `json:"action"` // kms_destroy_key, kms_rotate_key, pki_revoke_cert
		ResourceID   string `json:"resource_id"`
		ResourceName string `json:"resource_name"`
		Reason       string `json:"reason"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	if body.Action == "" || body.ResourceID == "" {
		http.Error(w, "action and resource_id are required", http.StatusBadRequest)
		return
	}
	actor := actorFromRequest(r)
	req := &models.QuorumRequest{
		ID:           uuid.New().String(),
		Action:       body.Action,
		ResourceID:   body.ResourceID,
		ResourceName: body.ResourceName,
		Reason:       body.Reason,
		RequestedBy:  actor,
		Status:       "pending",
		CreatedAt:    time.Now().UTC(),
	}
	if _, err := h.DB.Model(req).Insert(); err != nil {
		respondWithError(w, err)
		return
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("QUORUM_REQUEST", "quorum/"+req.Action+"/"+req.ResourceID, actor, map[string]interface{}{
			"request_id": req.ID, "reason": req.Reason,
		})
	}
	kms.GlobalAlertManager.SendAlert("QUORUM_REQUEST_CREATED", fmt.Sprintf("%s requested %s on %s", actor, req.Action, req.ResourceName), map[string]interface{}{
		"request_id": req.ID, "resource_id": req.ResourceID,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, req)
}

func (h *Handler) ApproveQuorumRequest(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	approver := actorFromRequest(r)

	var req models.QuorumRequest
	if err := h.DB.Model(&req).Where("id = ?", id).First(); err != nil {
		http.Error(w, "quorum request not found", http.StatusNotFound)
		return
	}
	if req.Status != "pending" {
		http.Error(w, "quorum request is already "+req.Status, http.StatusBadRequest)
		return
	}
	// Strict dual-control enforcement: requester cannot self-approve!
	if approver == req.RequestedBy {
		http.Error(w, "dual-control violation: a different administrator must approve this destructive action", http.StatusForbidden)
		return
	}

	// Atomically claim the pending request across all HA pods to prevent double-execution races
	claimRes, err := h.DB.Model((*models.QuorumRequest)(nil)).
		Set("status = ?, approved_by = ?", "executing", approver).
		Where("id = ? AND status = ?", id, "pending").
		Update()
	if err != nil {
		respondWithError(w, err)
		return
	}
	if claimRes.RowsAffected() == 0 {
		http.Error(w, "quorum request was already claimed or resolved", http.StatusConflict)
		return
	}

	var execErr error
	var note string
	switch req.Action {
	case "kms_destroy_key":
		var k *models.ManagedKey
		k, execErr = h.KMS.SetKeyState(req.ResourceID, models.KeyStateDestroyed, fmt.Sprintf("quorum:%s+%s", req.RequestedBy, approver))
		if execErr == nil {
			note = fmt.Sprintf("Key %q destroyed via dual-control approval", k.Name)
		}
	case "kms_rotate_key":
		var k *models.ManagedKey
		k, execErr = h.KMS.RotateKey(req.ResourceID, fmt.Sprintf("quorum:%s+%s", req.RequestedBy, approver))
		if execErr == nil {
			note = fmt.Sprintf("Key %q rotated to v%d via dual-control approval", k.Name, k.CurrentVersion)
		}
	case "pki_revoke_cert":
		var c *models.IssuedCertificate
		c, execErr = h.PKI.RevokeCertificate(req.ResourceID, "quorum: "+req.Reason, fmt.Sprintf("quorum:%s+%s", req.RequestedBy, approver))
		if execErr == nil {
			note = fmt.Sprintf("Certificate %q revoked via dual-control approval", c.CommonName)
		}
	default:
		_, _ = h.DB.Model((*models.QuorumRequest)(nil)).Set("status = ?, approved_by = ''", "pending").Where("id = ?", id).Update()
		http.Error(w, "unsupported quorum action: "+req.Action, http.StatusBadRequest)
		return
	}

	if execErr != nil {
		_, _ = h.DB.Model((*models.QuorumRequest)(nil)).Set("status = ?, approved_by = ''", "pending").Where("id = ?", id).Update()
		http.Error(w, "quorum execution failed: "+execErr.Error(), http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	req.Status = "executed"
	req.ApprovedBy = approver
	req.ResultNote = note
	req.ResolvedAt = &now
	if _, err := h.DB.Model(&req).WherePK().Update(); err != nil {
		respondWithError(w, err)
		return
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("QUORUM_EXECUTED", "quorum/"+req.Action+"/"+req.ResourceID, approver, map[string]interface{}{
			"request_id": req.ID, "requested_by": req.RequestedBy, "approved_by": approver, "note": note,
		})
	}
	kms.GlobalAlertManager.SendAlert("QUORUM_EXECUTED", note, map[string]interface{}{
		"request_id": req.ID, "requested_by": req.RequestedBy, "approved_by": approver,
	})
	respondWithJSON(w, req)
}

func (h *Handler) RejectQuorumRequest(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	actor := actorFromRequest(r)

	var req models.QuorumRequest
	if err := h.DB.Model(&req).Where("id = ?", id).First(); err != nil {
		http.Error(w, "quorum request not found", http.StatusNotFound)
		return
	}
	if req.Status != "pending" {
		http.Error(w, "quorum request is already "+req.Status, http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	req.Status = "rejected"
	req.ApprovedBy = actor
	req.ResultNote = "Rejected by " + actor
	req.ResolvedAt = &now
	if _, err := h.DB.Model(&req).WherePK().Update(); err != nil {
		respondWithError(w, err)
		return
	}
	if h.WAL != nil {
		_, _ = h.WAL.Append("QUORUM_REJECTED", "quorum/"+req.Action+"/"+req.ResourceID, actor, map[string]interface{}{"request_id": req.ID})
	}
	respondWithJSON(w, req)
}

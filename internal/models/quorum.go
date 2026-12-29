package models

import "time"

// QuorumRequest represents a dual-control approval request for a high-risk/destructive action.
// A different principal (Approver != RequestedBy) must approve before the action executes.
type QuorumRequest struct {
	ID           string     `pg:",pk" json:"id"`
	Action       string     `pg:",notnull" json:"action"` // kms_destroy_key, kms_rotate_key, pki_revoke_cert
	ResourceID   string     `pg:",notnull" json:"resource_id"`
	ResourceName string     `json:"resource_name"`
	Reason       string     `json:"reason,omitempty"`
	RequestedBy  string     `pg:",notnull" json:"requested_by"`
	ApprovedBy   string     `json:"approved_by,omitempty"`
	Status       string     `pg:",notnull" json:"status"` // pending, executed, rejected
	ResultNote   string     `json:"result_note,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	ResolvedAt   *time.Time `json:"resolved_at,omitempty"`
}

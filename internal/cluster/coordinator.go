package cluster

import "time"

// NodeInfo describes a single CryptKeeper instance in the cluster.
type NodeInfo struct {
	ID            string    `json:"id"`
	Hostname      string    `json:"hostname"`
	Address       string    `json:"address"`
	Role          string    `json:"role"` // LEADER or STANDBY
	Status        string    `json:"status"` // healthy, stale
	StartedAt     time.Time `json:"started_at"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
}

// Event is broadcast across all cluster nodes (e.g. backend_reload, key_revoked, seal_changed).
type Event struct {
	Type     string    `json:"type"`
	OriginID string    `json:"origin_id"`
	Resource string    `json:"resource,omitempty"`
	SentAt   time.Time `json:"sent_at"`
}

// Status summarizes cluster topology and HA state.
type Status struct {
	Mode       string     `json:"mode"` // postgres-ha (pluggable: raft, k8s-lease)
	NodeID     string     `json:"node_id"`
	IsLeader   bool       `json:"is_leader"`
	LeaderID   string     `json:"leader_id"`
	NodeCount  int        `json:"node_count"`
	HealthyCnt int        `json:"healthy_count"`
	Nodes      []NodeInfo `json:"nodes"`
}

// Coordinator is the pluggable clustering & HA interface.
// Implementations can use PostgreSQL Leases + LISTEN/NOTIFY (default),
// embedded HashiCorp Raft, or Kubernetes Lease objects.
type Coordinator interface {
	Start() error
	Stop() error
	NodeID() string
	IsLeader() bool
	Status() Status
	Broadcast(ev Event) error
	Subscribe(fn func(Event))
}

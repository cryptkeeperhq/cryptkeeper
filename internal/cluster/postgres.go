package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
)

const (
	clusterChannel    = "cryptkeeper_cluster_events"
	heartbeatInterval = 5 * time.Second
	leaseTTL          = 15 * time.Second
)

// PostgresCoordinator implements Coordinator using atomic PostgreSQL leases for leader election
// and PostgreSQL LISTEN/NOTIFY for low-latency cross-node event broadcast.
type PostgresCoordinator struct {
	db       *pg.DB
	nodeID   string
	hostname string
	address  string
	started  time.Time
	logger   *slog.Logger

	isLeader atomic.Bool
	leaderID atomic.Value // string

	mu          sync.RWMutex
	subscribers []func(Event)
	stopCh      chan struct{}
	stopped     bool
}

func NewPostgresCoordinator(db *pg.DB, address string, logger *slog.Logger) *PostgresCoordinator {
	if logger == nil {
		logger = slog.Default()
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	nodeID := os.Getenv("CRYPTKEEPER_NODE_ID")
	if nodeID == "" {
		nodeID = fmt.Sprintf("%s-%s", host, uuid.New().String()[:6])
	}
	c := &PostgresCoordinator{
		db:       db,
		nodeID:   nodeID,
		hostname: host,
		address:  address,
		started:  time.Now().UTC(),
		logger:   logger,
		stopCh:   make(chan struct{}),
	}
	c.leaderID.Store("")
	return c
}

func (c *PostgresCoordinator) ensureTables() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cluster_nodes (
			id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			address TEXT NOT NULL,
			started_at TIMESTAMPTZ NOT NULL,
			last_heartbeat TIMESTAMPTZ NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS cluster_leases (
			name TEXT PRIMARY KEY,
			leader_id TEXT NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL
		)`,
	}
	for _, s := range stmts {
		if _, err := c.db.Exec(s); err != nil {
			return err
		}
	}
	return nil
}

func (c *PostgresCoordinator) Start() error {
	if err := c.ensureTables(); err != nil {
		return fmt.Errorf("cluster: init tables: %w", err)
	}
	c.heartbeatAndElect()
	go c.loop()
	go c.listenLoop()
	c.logger.Info("Cluster coordinator started", "mode", "postgres-ha", "node_id", c.nodeID, "is_leader", c.IsLeader())
	return nil
}

func (c *PostgresCoordinator) Stop() error {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return nil
	}
	c.stopped = true
	close(c.stopCh)
	c.mu.Unlock()

	// Release leadership & remove node row cleanly on graceful shutdown
	_, _ = c.db.Exec(`DELETE FROM cluster_leases WHERE name = 'leader' AND leader_id = ?`, c.nodeID)
	_, _ = c.db.Exec(`DELETE FROM cluster_nodes WHERE id = ?`, c.nodeID)
	return nil
}

func (c *PostgresCoordinator) NodeID() string { return c.nodeID }
func (c *PostgresCoordinator) IsLeader() bool { return c.isLeader.Load() }

func (c *PostgresCoordinator) loop() {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			c.heartbeatAndElect()
		}
	}
}

func (c *PostgresCoordinator) heartbeatAndElect() {
	now := time.Now().UTC()
	expires := now.Add(leaseTTL)

	// Upsert node heartbeat
	_, _ = c.db.Exec(`
		INSERT INTO cluster_nodes (id, hostname, address, started_at, last_heartbeat)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET hostname = EXCLUDED.hostname, address = EXCLUDED.address, last_heartbeat = EXCLUDED.last_heartbeat
	`, c.nodeID, c.hostname, c.address, c.started, now)

	// Prune dead nodes (missed > 60s of heartbeats)
	_, _ = c.db.Exec(`DELETE FROM cluster_nodes WHERE last_heartbeat < ?`, now.Add(-60*time.Second))

	// Atomic leader lease acquisition / renewal
	var leader string
	_, err := c.db.QueryOne(pg.Scan(&leader), `
		INSERT INTO cluster_leases (name, leader_id, expires_at)
		VALUES ('leader', ?, ?)
		ON CONFLICT (name) DO UPDATE
		SET leader_id = CASE
				WHEN cluster_leases.leader_id = EXCLUDED.leader_id OR cluster_leases.expires_at < NOW()
				THEN EXCLUDED.leader_id
				ELSE cluster_leases.leader_id
			END,
			expires_at = CASE
				WHEN cluster_leases.leader_id = EXCLUDED.leader_id OR cluster_leases.expires_at < NOW()
				THEN EXCLUDED.expires_at
				ELSE cluster_leases.expires_at
			END
		RETURNING leader_id
	`, c.nodeID, expires)
	if err == nil {
		c.leaderID.Store(leader)
		c.isLeader.Store(leader == c.nodeID)
	} else {
		// Step down immediately on DB error to prevent split-brain leader execution
		c.isLeader.Store(false)
	}
}

func (c *PostgresCoordinator) listenLoop() {
	for {
		select {
		case <-c.stopCh:
			return
		default:
		}
		ln := c.db.Listen(context.Background(), clusterChannel)
		ch := ln.Channel()
		closed := false
		for !closed {
			select {
			case <-c.stopCh:
				_ = ln.Close()
				return
			case msg, ok := <-ch:
				if !ok {
					closed = true
					break
				}
				var ev Event
				if err := json.Unmarshal([]byte(msg.Payload), &ev); err != nil {
					continue
				}
				if ev.OriginID == c.nodeID {
					continue // Ignore our own echoes
				}
				c.mu.RLock()
				subs := append([]func(Event){}, c.subscribers...)
				c.mu.RUnlock()
				for _, fn := range subs {
					go fn(ev)
				}
			}
		}
		_ = ln.Close()
		// Reconnect after brief backoff if Postgres closed the LISTEN channel
		select {
		case <-c.stopCh:
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (c *PostgresCoordinator) Broadcast(ev Event) error {
	ev.OriginID = c.nodeID
	ev.SentAt = time.Now().UTC()
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = c.db.Exec(`SELECT pg_notify(?, ?)`, clusterChannel, string(payload))
	return err
}

func (c *PostgresCoordinator) Subscribe(fn func(Event)) {
	c.mu.Lock()
	c.subscribers = append(c.subscribers, fn)
	c.mu.Unlock()
}

func (c *PostgresCoordinator) Status() Status {
	leader, _ := c.leaderID.Load().(string)
	var rows []struct {
		ID            string
		Hostname      string
		Address       string
		StartedAt     time.Time
		LastHeartbeat time.Time
	}
	_, _ = c.db.Query(&rows, `SELECT id, hostname, address, started_at, last_heartbeat FROM cluster_nodes ORDER BY started_at ASC`)

	now := time.Now().UTC()
	nodes := make([]NodeInfo, 0, len(rows))
	healthyCnt := 0
	for _, r := range rows {
		role := "STANDBY"
		if r.ID == leader {
			role = "LEADER"
		}
		st := "healthy"
		if now.Sub(r.LastHeartbeat) > leaseTTL {
			st = "stale"
		} else {
			healthyCnt++
		}
		nodes = append(nodes, NodeInfo{
			ID:            r.ID,
			Hostname:      r.Hostname,
			Address:       r.Address,
			Role:          role,
			Status:        st,
			StartedAt:     r.StartedAt,
			LastHeartbeat: r.LastHeartbeat,
		})
	}

	return Status{
		Mode:       "postgres-ha",
		NodeID:     c.nodeID,
		IsLeader:   c.IsLeader(),
		LeaderID:   leader,
		NodeCount:  len(nodes),
		HealthyCnt: healthyCnt,
		Nodes:      nodes,
	}
}

package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-pg/pg/v10"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

var safeSQLIdentRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,48}$`)

// DynamicDBRole defines a template for minting short-lived ephemeral PostgreSQL users.
type DynamicDBRole struct {
	tableName         struct{}  `pg:"dynamic_db_roles"`
	Name              string    `json:"name" pg:"name,pk"`
	DatabaseName      string    `json:"database_name" pg:"database_name"`
	AccessMode        string    `json:"access_mode" pg:"access_mode"` // "readonly" or "readwrite"
	DefaultTTLSeconds int       `json:"default_ttl_seconds" pg:"default_ttl_seconds"`
	MaxTTLSeconds     int       `json:"max_ttl_seconds" pg:"max_ttl_seconds"`
	CreatedBy         string    `json:"created_by" pg:"created_by"`
	CreatedAt         time.Time `json:"created_at" pg:"created_at"`
}

// DynamicDBLease tracks a live ephemeral database credential lease until expiration or revocation.
type DynamicDBLease struct {
	tableName  struct{}  `pg:"dynamic_db_leases"`
	LeaseID    string    `json:"lease_id" pg:"lease_id,pk"`
	RoleName   string    `json:"role_name" pg:"role_name"`
	DBUsername string    `json:"username" pg:"db_username"`
	Database   string    `json:"database" pg:"database"`
	IssuedTo   string    `json:"issued_to" pg:"issued_to"`
	ExpiresAt  time.Time `json:"expires_at" pg:"expires_at"`
	Revoked    bool      `json:"revoked" pg:"revoked"`
	CreatedAt  time.Time `json:"created_at" pg:"created_at"`
}

func initDynamicDBTables(db *pg.DB) {
	if db == nil {
		return
	}
	_, _ = db.Exec(`
		CREATE TABLE IF NOT EXISTS dynamic_db_roles (
			name TEXT PRIMARY KEY,
			database_name TEXT NOT NULL DEFAULT 'cryptkeeper',
			access_mode TEXT NOT NULL DEFAULT 'readonly',
			default_ttl_seconds INT NOT NULL DEFAULT 3600,
			max_ttl_seconds INT NOT NULL DEFAULT 86400,
			created_by TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		CREATE TABLE IF NOT EXISTS dynamic_db_leases (
			lease_id TEXT PRIMARY KEY,
			role_name TEXT NOT NULL,
			db_username TEXT NOT NULL,
			database TEXT NOT NULL DEFAULT 'cryptkeeper',
			issued_to TEXT NOT NULL DEFAULT '',
			expires_at TIMESTAMPTZ NOT NULL,
			revoked BOOLEAN NOT NULL DEFAULT FALSE,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
	`)
}

func (h *Handler) ListDynamicDBRoles(w http.ResponseWriter, r *http.Request) {
	var roles []DynamicDBRole
	if err := h.DB.Model(&roles).Order("created_at DESC").Select(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if roles == nil {
		roles = []DynamicDBRole{}
	}
	respondWithJSON(w, roles)
}

func (h *Handler) CreateDynamicDBRole(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name              string `json:"name"`
		DatabaseName      string `json:"database_name"`
		AccessMode        string `json:"access_mode"`
		DefaultTTLSeconds int    `json:"default_ttl_seconds"`
		MaxTTLSeconds     int    `json:"max_ttl_seconds"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		return
	}
	name := strings.ToLower(strings.TrimSpace(body.Name))
	if !safeSQLIdentRe.MatchString(name) {
		http.Error(w, "role name must match ^[a-z][a-z0-9_]{1,48}$", http.StatusBadRequest)
		return
	}
	dbName := strings.TrimSpace(body.DatabaseName)
	if dbName == "" {
		dbName = h.Config.Database.Name
	}
	if !safeSQLIdentRe.MatchString(strings.ToLower(dbName)) {
		http.Error(w, "invalid database_name", http.StatusBadRequest)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.AccessMode))
	if mode == "" {
		mode = "readonly"
	}
	if mode != "readonly" && mode != "readwrite" {
		http.Error(w, "access_mode must be readonly or readwrite", http.StatusBadRequest)
		return
	}
	if body.DefaultTTLSeconds <= 0 {
		body.DefaultTTLSeconds = 3600
	}
	if body.MaxTTLSeconds <= 0 {
		body.MaxTTLSeconds = 86400
	}
	if body.DefaultTTLSeconds > body.MaxTTLSeconds {
		body.DefaultTTLSeconds = body.MaxTTLSeconds
	}

	role := &DynamicDBRole{
		Name:              name,
		DatabaseName:      dbName,
		AccessMode:        mode,
		DefaultTTLSeconds: body.DefaultTTLSeconds,
		MaxTTLSeconds:     body.MaxTTLSeconds,
		CreatedBy:         actorFromRequest(r),
		CreatedAt:         time.Now().UTC(),
	}
	if _, err := h.DB.Model(role).Insert(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = h.recordWAL("DB_ROLE_CREATE", "db/role/"+role.Name, actorFromRequest(r), map[string]interface{}{
		"database": role.DatabaseName, "access_mode": role.AccessMode, "default_ttl_seconds": role.DefaultTTLSeconds,
	})
	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, role)
}

func (h *Handler) DeleteDynamicDBRole(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	if _, err := h.DB.Model((*DynamicDBRole)(nil)).Where("name = ?", name).Delete(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = h.recordWAL("DB_ROLE_DELETE", "db/role/"+name, actorFromRequest(r), nil)
	w.WriteHeader(http.StatusNoContent)
}

// MintDynamicDBCreds creates a short-lived PostgreSQL login role with VALID UNTIL expiration
// and records a lease so CryptKeeper automatically revokes and drops it on expiry.
func (h *Handler) MintDynamicDBCreds(w http.ResponseWriter, r *http.Request) {
	roleName := mux.Vars(r)["name"]
	var role DynamicDBRole
	if err := h.DB.Model(&role).Where("name = ?", roleName).First(); err != nil {
		http.Error(w, "dynamic DB role not found", http.StatusNotFound)
		return
	}

	ttlSec := role.DefaultTTLSeconds
	if r.ContentLength > 0 {
		var body struct {
			TTLSeconds int `json:"ttl_seconds"`
		}
		if err := decodeJSONBody(w, r, &body); err != nil {
			return
		}
		if body.TTLSeconds > 0 {
			ttlSec = body.TTLSeconds
		}
	}
	if ttlSec > role.MaxTTLSeconds {
		ttlSec = role.MaxTTLSeconds
	}
	if ttlSec < 60 {
		ttlSec = 60
	}

	randUser := make([]byte, 4)
	randPass := make([]byte, 24)
	_, _ = rand.Read(randUser)
	_, _ = rand.Read(randPass)
	username := fmt.Sprintf("ck_dyn_%s", hex.EncodeToString(randUser))
	password := base64.RawURLEncoding.EncodeToString(randPass)
	expiresAt := time.Now().UTC().Add(time.Duration(ttlSec) * time.Second)

	// Create ephemeral Postgres role with VALID UNTIL + least-privilege grants
	createSQL := fmt.Sprintf(
		"CREATE ROLE %s WITH LOGIN PASSWORD '%s' VALID UNTIL '%s'",
		username, password, expiresAt.Format("2006-01-02 15:04:05+00"),
	)
	if _, err := h.DB.Exec(createSQL); err != nil {
		http.Error(w, "failed to provision ephemeral DB role: "+err.Error(), http.StatusInternalServerError)
		return
	}
	privs := "SELECT"
	if role.AccessMode == "readwrite" {
		privs = "SELECT, INSERT, UPDATE, DELETE"
	}
	_, _ = h.DB.Exec(fmt.Sprintf("GRANT USAGE ON SCHEMA public TO %s", username))
	_, _ = h.DB.Exec(fmt.Sprintf("GRANT %s ON ALL TABLES IN SCHEMA public TO %s", privs, username))

	actor := actorFromRequest(r)
	lease := &DynamicDBLease{
		LeaseID:    uuid.New().String(),
		RoleName:   role.Name,
		DBUsername: username,
		Database:   role.DatabaseName,
		IssuedTo:   actor,
		ExpiresAt:  expiresAt,
		CreatedAt:  time.Now().UTC(),
	}
	_, _ = h.DB.Model(lease).Insert()
	_ = h.recordWAL("DB_LEASE_MINT", "db/lease/"+lease.LeaseID, actor, map[string]interface{}{
		"role": role.Name, "username": username, "expires_at": expiresAt.Format(time.RFC3339),
	})

	w.WriteHeader(http.StatusCreated)
	respondWithJSON(w, map[string]interface{}{
		"lease_id":   lease.LeaseID,
		"role_name":  role.Name,
		"username":   username,
		"password":   password,
		"database":   role.DatabaseName,
		"expires_at": expiresAt.Format(time.RFC3339),
	})
}

func (h *Handler) ListDynamicDBLeases(w http.ResponseWriter, r *http.Request) {
	var leases []DynamicDBLease
	if err := h.DB.Model(&leases).Order("created_at DESC").Limit(100).Select(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if leases == nil {
		leases = []DynamicDBLease{}
	}
	respondWithJSON(w, leases)
}

func (h *Handler) RevokeDynamicDBLease(w http.ResponseWriter, r *http.Request) {
	leaseID := mux.Vars(r)["id"]
	var lease DynamicDBLease
	if err := h.DB.Model(&lease).Where("lease_id = ?", leaseID).First(); err != nil {
		http.Error(w, "lease not found", http.StatusNotFound)
		return
	}
	h.dropDynamicDBRole(lease.DBUsername)
	_, _ = h.DB.Model(&lease).Set("revoked = ?", true).WherePK().Update()
	_ = h.recordWAL("DB_LEASE_REVOKE", "db/lease/"+lease.LeaseID, actorFromRequest(r), map[string]interface{}{
		"username": lease.DBUsername,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) dropDynamicDBRole(username string) {
	if h.DB == nil || !safeSQLIdentRe.MatchString(username) {
		return
	}
	_, _ = h.DB.Exec(fmt.Sprintf("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %s", username))
	_, _ = h.DB.Exec(fmt.Sprintf("REVOKE USAGE ON SCHEMA public FROM %s", username))
	_, _ = h.DB.Exec(fmt.Sprintf("DROP ROLE IF EXISTS %s", username))
}

// StartDynamicDBLeaseReaper runs on the cluster leader to drop expired ephemeral Postgres roles.
func (h *Handler) StartDynamicDBLeaseReaper(isLeader func() bool) {
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if h.DB == nil || (isLeader != nil && !isLeader()) {
				continue
			}
			var expired []DynamicDBLease
			if err := h.DB.Model(&expired).
				Where("revoked = false AND expires_at <= ?", time.Now().UTC()).
				Select(); err != nil {
				continue
			}
			for _, l := range expired {
				h.dropDynamicDBRole(l.DBUsername)
				_, _ = h.DB.Model(&l).Set("revoked = ?", true).WherePK().Update()
				_ = h.recordWAL("DB_LEASE_EXPIRE", "db/lease/"+l.LeaseID, "system:reaper", map[string]interface{}{
					"username": l.DBUsername,
				})
			}
		}
	}()
}

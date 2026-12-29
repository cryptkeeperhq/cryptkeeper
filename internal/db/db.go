package db

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"

	"github.com/cryptkeeperhq/cryptkeeper/config"
	"github.com/cryptkeeperhq/cryptkeeper/internal/models"
	"github.com/go-pg/pg/v10"
	"github.com/go-pg/pg/v10/orm"
)

var DB *pg.DB
var logger *slog.Logger

func Get() *pg.DB {
	return DB
}

func Init(config *config.Config) *pg.DB {
	if config == nil {
		log.Fatalf("Config cannot be nil")
	}
	validateConfig(config)
	logger = config.Logger

	DB = pg.Connect(&pg.Options{
		Addr:     fmt.Sprintf("%s:%d", config.Database.Host, config.Database.Port),
		User:     config.Database.User,
		Password: config.Database.Password,
		Database: config.Database.Name,
		PoolSize: 10,
	})

	DB.AddQueryHook(dbLogger{})
	createSchema(DB)

	logger.Debug("Database connection established and schema created.")
	return DB
}

func Close() error {
	if DB != nil {
		logger.Debug("Closing database connection.")
		return DB.Close()
	}
	return nil
}

type dbLogger struct{}

func (d dbLogger) BeforeQuery(c context.Context, q *pg.QueryEvent) (context.Context, error) {
	return c, nil
}

func (d dbLogger) AfterQuery(c context.Context, q *pg.QueryEvent) error {
	query, err := q.FormattedQuery()
	if err != nil {
		return err
	}
	logger.Debug(string(query))
	return nil
}

func createSchema(db *pg.DB) error {
	models := []interface{}{
		(*models.Path)(nil),
		(*models.Secret)(nil),
		(*models.User)(nil),
		(*models.Group)(nil),
		(*models.Certificate)(nil),
		(*models.UserGroup)(nil),
		(*models.SecretDeletion)(nil),
		(*models.Notification)(nil),
		(*models.SharedLink)(nil),
		(*models.AuditLog)(nil),
		(*models.ApprovalRequest)(nil),
		(*models.AccessLog)(nil),
		(*models.RootCA)(nil),
		(*models.SubCA)(nil),
		(*models.CertificateAuthority)(nil),
		(*models.CertificateTemplate)(nil),
		(*models.AppRole)(nil),
		(*models.Policy)(nil),
		(*models.UserPolicy)(nil),
		(*models.GroupPolicy)(nil),
		(*models.AppPolicy)(nil),
		(*models.PolicyAuditLog)(nil),
		(*models.SchedulerMetadata)(nil),
		(*models.Tenant)(nil),
		(*models.KeyBackendRecord)(nil),
		(*models.ManagedKey)(nil),
		(*models.KeyVersion)(nil),
		(*models.IntermediateCA)(nil),
		(*models.IssuedCertificate)(nil),
		(*models.RoleBinding)(nil),
		(*models.ServiceToken)(nil),
		(*models.Transformation)(nil),
		(*models.TokenRecord)(nil),
		(*models.SyncRule)(nil),
		(*models.QuorumRequest)(nil),
		(*models.OIDCProvider)(nil),
		(*models.WebhookSubscription)(nil),
		(*models.WebhookDelivery)(nil),
	}

	for _, model := range models {
		err := db.Model(model).CreateTable(&orm.CreateTableOptions{
			IfNotExists: true,
		})
		if err != nil {
			logger.Error("Failed to create table for model %T: %v", model, err)
			os.Exit(1)
		}
	}

	// Idempotent column migrations for upgraded tables
	migrations := []string{
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default'`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS backend_id text NOT NULL DEFAULT 'postgres'`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS backend_type text NOT NULL DEFAULT 'postgres'`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS external_ref text`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS external_key_id text`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS external_alias text`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS cloud_region text`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS key_mode text NOT NULL DEFAULT 'local'`,
		`ALTER TABLE key_versions ADD COLUMN IF NOT EXISTS external_version_uri text`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS rotation_interval_days integer NOT NULL DEFAULT 0`,
		`ALTER TABLE managed_keys ADD COLUMN IF NOT EXISTS next_rotation_at timestamptz`,
		`ALTER TABLE transformations ADD COLUMN IF NOT EXISTS algorithm text DEFAULT 'ff1'`,
		`ALTER TABLE transformations ADD COLUMN IF NOT EXISTS keep_first integer NOT NULL DEFAULT 0`,
		`ALTER TABLE transformations ADD COLUMN IF NOT EXISTS convergent boolean NOT NULL DEFAULT false`,
		`ALTER TABLE transformations ADD COLUMN IF NOT EXISTS ttl_seconds integer NOT NULL DEFAULT 0`,
		`ALTER TABLE token_records ADD COLUMN IF NOT EXISTS value_hash text`,
		`ALTER TABLE token_records ADD COLUMN IF NOT EXISTS expires_at timestamptz`,
		`ALTER TABLE role_bindings ADD COLUMN IF NOT EXISTS resource_type text DEFAULT '*'`,
		`ALTER TABLE role_bindings ADD COLUMN IF NOT EXISTS resource_patterns jsonb`,
		`ALTER TABLE role_bindings ADD COLUMN IF NOT EXISTS actions jsonb`,
		`ALTER TABLE service_tokens ADD COLUMN IF NOT EXISTS resource_type text DEFAULT '*'`,
		`ALTER TABLE service_tokens ADD COLUMN IF NOT EXISTS resource_patterns jsonb`,
		`ALTER TABLE service_tokens ADD COLUMN IF NOT EXISTS actions jsonb`,
		`ALTER TABLE issued_certificates ADD COLUMN IF NOT EXISTS tags jsonb`,
		`ALTER TABLE paths ADD COLUMN IF NOT EXISTS tags jsonb`,
		`INSERT INTO tenants (id, name, description, default_backend_id, created_at) VALUES ('default', 'Default Tenant', 'Primary KMaaS tenant', 'postgres', NOW()) ON CONFLICT (id) DO NOTHING`,
		`INSERT INTO role_bindings (id, tenant_id, principal_type, principal_id, role, created_by, created_at) VALUES ('bootstrap-admin', 'default', 'user', 'admin', 'admin', 'system', NOW()) ON CONFLICT (id) DO NOTHING`,
	}
	for _, stmt := range migrations {
		if _, err := db.Exec(stmt); err != nil {
			logger.Warn("Schema migration note", "stmt", stmt, "error", err)
		}
	}

	logger.Debug("Schema created successfully.")
	return nil
}

func validateConfig(config *config.Config) {
	if config.Database.Host == "" || config.Database.Port == 0 || config.Database.User == "" || config.Database.Password == "" || config.Database.Name == "" {
		log.Fatalf("Database configuration is incomplete.")
	}
}

package config

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/viper"
)

type Config struct {
	Env string `mapstructure:"env"` // "development" (default) or "production"

	Server struct {
		Host   string
		Port   int
		JWTKey string `mapstructure:"jwt_key"`
	}

	TLS struct {
		Enabled  bool
		CertFile string `mapstructure:"cert_file"`
		KeyFile  string `mapstructure:"key_file"`
		CaFile   string `mapstructure:"ca"`
	}

	KMIP struct {
		Enabled           bool
		Host              string
		Port              int
		CertFile          string   `mapstructure:"cert_file"`
		KeyFile           string   `mapstructure:"key_file"`
		CaFile            string   `mapstructure:"ca"`
		RequireClientCert bool     `mapstructure:"require_client_cert"`
		TLSMode           string   `mapstructure:"tls_mode"`    // "auto-pki" (default) or "static"
		ServerSANs        []string `mapstructure:"server_sans"` // Extra DNS/IP SANs for PKI-issued KMIP server cert
	}

	WAL struct {
		Enabled          bool
		Dir              string
		AnchorFile       string `mapstructure:"anchor_file"`
		AnchorWebhookURL string `mapstructure:"anchor_webhook_url"`
		FailClosed       bool   `mapstructure:"fail_closed"`
	}

	Database struct {
		Host     string
		Port     int
		User     string
		Password string
		Name     string
		SSLMode  string
	}

	Security struct {
		MasterKey   string `mapstructure:"master_key"`
		StartSealed bool   `mapstructure:"start_sealed"`
		ZeroDiskKey bool   `mapstructure:"zero_disk_key"`
	}

	Sync struct {
		Platform string
		Vault    struct {
			Address string
			Token   string
		}
		AWS struct {
			Region          string
			AccessKeyID     string
			SecretAccessKey string
		}
		Azure struct {
			TenantID     string
			ClientID     string
			ClientSecret string
			KeyVaultName string
		}
	}

	Logger *slog.Logger
}

func LoadConfig() (*Config, error) {
	viper.SetConfigName("config")
	viper.SetConfigType("yaml")
	viper.AddConfigPath(".")
	viper.AddConfigPath("/")
	viper.AddConfigPath("/etc/cryptkeeper/")
	viper.AddConfigPath("$HOME/.cryptkeeper")

	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, err
		}
	}

	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		return nil, err
	}

	// Defaults
	if cfg.Server.Host == "" {
		cfg.Server.Host = "localhost"
	}
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 8000
	}
	if cfg.KMIP.Host == "" {
		cfg.KMIP.Host = "localhost"
	}
	if cfg.KMIP.Port == 0 {
		cfg.KMIP.Port = 5696
	}
	if cfg.KMIP.TLSMode == "" {
		cfg.KMIP.TLSMode = "auto-pki"
	}
	if m := strings.TrimSpace(viper.GetString("KMIP_TLS_MODE")); m != "" {
		cfg.KMIP.TLSMode = m
	}
	if sans := strings.TrimSpace(viper.GetString("KMIP_SERVER_SANS")); sans != "" {
		var list []string
		for _, s := range strings.Split(sans, ",") {
			if t := strings.TrimSpace(s); t != "" {
				list = append(list, t)
			}
		}
		if len(list) > 0 {
			cfg.KMIP.ServerSANs = list
		}
	}
	if cfg.WAL.Dir == "" {
		cfg.WAL.Dir = "./data/wal"
	}

	// Environment variable overrides
	if env := strings.TrimSpace(viper.GetString("CRYPTKEEPER_ENV")); env != "" {
		cfg.Env = env
	}
	if cfg.Env == "" {
		cfg.Env = "development"
	}
	if jwtKey := viper.GetString("JWT_KEY"); jwtKey != "" {
		cfg.Server.JWTKey = jwtKey
	}
	if host := viper.GetString("DB_HOST"); host != "" {
		cfg.Database.Host = host
	}
	if port := viper.GetInt("DB_PORT"); port != 0 {
		cfg.Database.Port = port
	}
	if user := viper.GetString("DB_USER"); user != "" {
		cfg.Database.User = user
	}
	if password := viper.GetString("DB_PASSWORD"); password != "" {
		cfg.Database.Password = password
	}
	if name := viper.GetString("DB_NAME"); name != "" {
		cfg.Database.Name = name
	}
	if sslmode := viper.GetString("DB_SSLMODE"); sslmode != "" {
		cfg.Database.SSLMode = sslmode
	}
	if masterKey := viper.GetString("MASTER_KEY"); masterKey != "" {
		cfg.Security.MasterKey = masterKey
	}
	if walDir := viper.GetString("WAL_DIR"); walDir != "" {
		cfg.WAL.Dir = walDir
	}
	if anchorFile := viper.GetString("WAL_ANCHOR_FILE"); anchorFile != "" {
		cfg.WAL.AnchorFile = anchorFile
	}
	if anchorWebhook := viper.GetString("WAL_ANCHOR_WEBHOOK_URL"); anchorWebhook != "" {
		cfg.WAL.AnchorWebhookURL = anchorWebhook
	}
	if strings.EqualFold(viper.GetString("CRYPTKEEPER_START_SEALED"), "true") || viper.GetString("CRYPTKEEPER_START_SEALED") == "1" {
		cfg.Security.StartSealed = true
	}
	if strings.EqualFold(viper.GetString("CRYPTKEEPER_ZERO_DISK_KEY"), "true") || viper.GetString("CRYPTKEEPER_ZERO_DISK_KEY") == "1" {
		cfg.Security.ZeroDiskKey = true
	}
	if strings.EqualFold(viper.GetString("WAL_FAIL_CLOSED"), "true") || viper.GetString("WAL_FAIL_CLOSED") == "1" {
		cfg.WAL.FailClosed = true
	}

	opts := &slog.HandlerOptions{
		Level:     slog.LevelInfo,
		AddSource: false,
	}
	cfg.Logger = slog.New(slog.NewJSONHandler(os.Stdout, opts))

	if err := ValidateProductionSecrets(&cfg); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// IsProduction reports whether the server is configured to run in production mode.
func (c *Config) IsProduction() bool {
	return strings.EqualFold(c.Env, "production") || strings.EqualFold(c.Env, "prod")
}

// ValidateProductionSecrets refuses to boot in production mode if default or weak secrets are configured.
func ValidateProductionSecrets(cfg *Config) error {
	isProd := cfg.IsProduction()

	insecureJWTs := map[string]bool{
		"":                                             true,
		"cryptkeeper_jwt_key":                          true,
		"cryptkeeper-k8s-dev-jwt-secret-change-in-prod": true,
	}
	insecureDBPasswords := map[string]bool{
		"":                 true,
		"mysecretpassword": true,
		"postgres":         true,
		"password":         true,
	}

	jwtWeak := insecureJWTs[cfg.Server.JWTKey] || len(cfg.Server.JWTKey) < 32
	dbWeak := insecureDBPasswords[cfg.Database.Password]

	if isProd {
		if jwtWeak {
			return fmt.Errorf("config: refusing to boot in production mode with default or weak jwt_key (must be >= 32 random chars via JWT_KEY)")
		}
		if dbWeak {
			return fmt.Errorf("config: refusing to boot in production mode with default or empty database password (set DB_PASSWORD)")
		}
	} else if cfg.Logger != nil && (jwtWeak || dbWeak) {
		cfg.Logger.Warn("Using local development default secrets; set CRYPTKEEPER_ENV=production with strong JWT_KEY and DB_PASSWORD for production")
	}
	return nil
}

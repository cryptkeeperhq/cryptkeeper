package config

import (
	"log/slog"
	"os"

	"github.com/spf13/viper"
)

type Config struct {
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
		CertFile          string `mapstructure:"cert_file"`
		KeyFile           string `mapstructure:"key_file"`
		CaFile            string `mapstructure:"ca"`
		RequireClientCert bool   `mapstructure:"require_client_cert"`
	}

	WAL struct {
		Enabled bool
		Dir     string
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
		MasterKey string `mapstructure:"master_key"`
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
	if cfg.WAL.Dir == "" {
		cfg.WAL.Dir = "./data/wal"
	}

	// Environment variable overrides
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

	opts := &slog.HandlerOptions{
		Level:     slog.LevelInfo,
		AddSource: false,
	}
	cfg.Logger = slog.New(slog.NewJSONHandler(os.Stdout, opts))

	return &cfg, nil
}

package config

import "testing"

func TestValidateProductionSecrets(t *testing.T) {
	cfg := &Config{Env: "production"}
	cfg.Server.JWTKey = "cryptkeeper_jwt_key"
	cfg.Database.Password = "mysecretpassword"

	if err := ValidateProductionSecrets(cfg); err == nil {
		t.Fatal("expected production mode to refuse default jwt_key")
	}

	cfg.Server.JWTKey = "a-very-strong-random-32-plus-char-jwt-secret-key"
	if err := ValidateProductionSecrets(cfg); err == nil {
		t.Fatal("expected production mode to refuse default database password")
	}

	cfg.Database.Password = "Str0ng-Pr0d-DB-Passw0rd!"
	if err := ValidateProductionSecrets(cfg); err != nil {
		t.Fatalf("expected valid production secrets to pass, got: %v", err)
	}

	// Development mode should allow local defaults without failing boot
	devCfg := &Config{Env: "development"}
	devCfg.Server.JWTKey = "cryptkeeper_jwt_key"
	devCfg.Database.Password = "mysecretpassword"
	if err := ValidateProductionSecrets(devCfg); err != nil {
		t.Fatalf("expected dev mode to allow local defaults, got: %v", err)
	}
}

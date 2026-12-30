package handlers

import (
	"strings"
	"testing"
)

func TestNormalizeSecretPayload(t *testing.T) {
	t.Parallel()

	longKey := strings.Repeat("a", maxSecretKeyBytes+1)
	longValue := strings.Repeat("v", maxSecretValueBytes+1)

	tests := []struct {
		name         string
		req          CreateSecretRequest
		requireKey   bool
		requireValue bool
		wantErr      string
		wantValue    string
		wantMulti    bool
	}{
		{
			name:         "plain text secret",
			req:          CreateSecretRequest{Key: " DB_PASSWORD ", Value: "s3cr3t"},
			requireKey:   true,
			requireValue: true,
			wantValue:    "s3cr3t",
		},
		{
			name:         "missing key",
			req:          CreateSecretRequest{Value: "s3cr3t"},
			requireKey:   true,
			requireValue: true,
			wantErr:      "secret key is required",
		},
		{
			name:         "missing value",
			req:          CreateSecretRequest{Key: "FOO"},
			requireKey:   true,
			requireValue: true,
			wantErr:      "secret value is required",
		},
		{
			name:         "key too long",
			req:          CreateSecretRequest{Key: longKey, Value: "x"},
			requireKey:   true,
			requireValue: true,
			wantErr:      "secret key exceeds",
		},
		{
			name:         "value too long",
			req:          CreateSecretRequest{Key: "FOO", Value: longValue},
			requireKey:   true,
			requireValue: true,
			wantErr:      "secret value exceeds",
		},
		{
			name: "multi value map",
			req: CreateSecretRequest{
				Key:          "db",
				IsMultiValue: true,
				MultiValue: map[string]interface{}{
					"username": "app",
					"password": "s3cr3t",
				},
			},
			requireKey:   true,
			requireValue: true,
			wantMulti:    true,
		},
		{
			name: "json object string",
			req: CreateSecretRequest{
				Key:          "db",
				IsMultiValue: true,
				Value:        `{"username":"app","password":"s3cr3t"}`,
			},
			requireKey:   true,
			requireValue: true,
			wantMulti:    true,
			wantValue:    `{"password":"s3cr3t","username":"app"}`,
		},
		{
			name: "json array",
			req: CreateSecretRequest{
				Key:          "hosts",
				IsMultiValue: true,
				Value:        `["a.internal","b.internal"]`,
			},
			requireKey:   true,
			requireValue: true,
			wantMulti:    true,
			wantValue:    `["a.internal","b.internal"]`,
		},
		{
			name: "invalid json",
			req: CreateSecretRequest{
				Key:          "db",
				IsMultiValue: true,
				Value:        `{"username":`,
			},
			requireKey:   true,
			requireValue: true,
			wantErr:      "not valid JSON",
		},
		{
			name: "empty multi value object",
			req: CreateSecretRequest{
				Key:          "db",
				IsMultiValue: true,
				MultiValue:   map[string]interface{}{},
			},
			requireKey:   true,
			requireValue: true,
			wantErr:      "at least one entry",
		},
		{
			name: "blank multi value key",
			req: CreateSecretRequest{
				Key:        "db",
				MultiValue: map[string]interface{}{" ": "x"},
			},
			requireKey:   true,
			requireValue: true,
			wantErr:      "non-empty",
		},
		{
			name: "json object string is stored as multi-value",
			req: CreateSecretRequest{
				Key:   "raw",
				Value: `{"keep":"string"}`,
			},
			requireKey:   true,
			requireValue: true,
			wantMulti:    true,
			wantValue:    `{"keep":"string"}`,
		},
		{
			name: "nested json object",
			req: CreateSecretRequest{
				Key:          "db",
				IsMultiValue: true,
				Value:        `{"primary":{"host":"db.internal","port":5432},"replicas":[]}`,
			},
			requireKey:   true,
			requireValue: true,
			wantMulti:    true,
		},
		{
			name: "invalid json-looking text stays a string",
			req: CreateSecretRequest{
				Key:   "raw",
				Value: `{not-json`,
			},
			requireKey:   true,
			requireValue: true,
			wantValue:    `{not-json`,
		},
		{
			name: "control character in key",
			req: CreateSecretRequest{
				Key:   "bad\nkey",
				Value: "x",
			},
			requireKey:   true,
			requireValue: true,
			wantErr:      "invalid characters",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := normalizeSecretPayload(tt.req, tt.requireKey, tt.requireValue)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error %q does not contain %q", err.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantValue != "" && got.Value != tt.wantValue {
				t.Fatalf("value = %q, want %q", got.Value, tt.wantValue)
			}
			if got.IsMultiValue != tt.wantMulti {
				t.Fatalf("is_multi_value = %v, want %v", got.IsMultiValue, tt.wantMulti)
			}
			if tt.wantMulti && got.Value == "" {
				t.Fatal("expected canonical JSON value")
			}
		})
	}
}

func TestAttachParsedSecretValue(t *testing.T) {
	t.Parallel()

	resp := SecretResponse{Value: `{"username":"app","password":"s3cr3t"}`}
	attachParsedSecretValue(&resp)
	if !resp.IsMultiValue {
		t.Fatal("expected JSON object secrets to be treated as multi-value")
	}
	if resp.MultiValue["username"] != "app" {
		t.Fatalf("username = %v", resp.MultiValue["username"])
	}

	plain := SecretResponse{Value: "not-json"}
	attachParsedSecretValue(&plain)
	if plain.IsMultiValue || plain.MultiValue != nil {
		t.Fatal("plain secrets should stay unstructured")
	}
}

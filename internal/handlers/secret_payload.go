package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	maxSecretRequestBytes = 128 << 10 // 128 KiB request body
	maxSecretKeyBytes     = 256
	maxSecretValueBytes   = 64 << 10 // 64 KiB plaintext, typical KV secret bound
	maxMultiValueEntries  = 256
	maxMultiValueKeyBytes = 256
)

// normalizedSecretPayload is the validated plaintext form written to storage.
type normalizedSecretPayload struct {
	Key          string
	Value        string
	IsMultiValue bool
	MultiValue   map[string]interface{}
}

func decodeSecretRequest(w http.ResponseWriter, r *http.Request) (CreateSecretRequest, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSecretRequestBytes)

	var req CreateSecretRequest
	dec := json.NewDecoder(r.Body)
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf("invalid secret payload: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return req, errors.New("invalid secret payload: trailing data")
	}
	return req, nil
}

func validateSecretKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", errors.New("secret key is required")
	}
	if len(key) > maxSecretKeyBytes {
		return "", fmt.Errorf("secret key exceeds %d bytes", maxSecretKeyBytes)
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("secret key contains invalid characters")
		}
	}
	return key, nil
}

func validateSecretValueSize(value string) error {
	if len(value) > maxSecretValueBytes {
		return fmt.Errorf("secret value exceeds %d bytes", maxSecretValueBytes)
	}
	return nil
}

func parseJSONSecret(raw string) (interface{}, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("JSON secret value is required")
	}
	if err := validateSecretValueSize(raw); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var parsed interface{}
	if err := dec.Decode(&parsed); err != nil {
		return nil, errors.New("secret value is not valid JSON")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("secret value is not valid JSON")
	}
	return parsed, nil
}

func jsonObjectFromValue(parsed interface{}) (map[string]interface{}, bool) {
	obj, ok := parsed.(map[string]interface{})
	return obj, ok
}

func validateJSONValue(parsed interface{}) error {
	switch v := parsed.(type) {
	case map[string]interface{}:
		return validateJSONObject(v, false)
	case []interface{}:
		if len(v) > maxMultiValueEntries {
			return fmt.Errorf("JSON array exceeds %d entries", maxMultiValueEntries)
		}
		for _, item := range v {
			if err := validateJSONValue(item); err != nil {
				return err
			}
		}
		return nil
	case string, json.Number, float64, bool, nil:
		return nil
	default:
		return errors.New("JSON secret contains an unsupported value type")
	}
}

func validateJSONObject(values map[string]interface{}, requireEntries bool) error {
	if values == nil {
		return errors.New("multi-value secret requires a JSON object")
	}
	if requireEntries && len(values) == 0 {
		return errors.New("multi-value secret must contain at least one entry")
	}
	if len(values) > maxMultiValueEntries {
		return fmt.Errorf("multi-value secret exceeds %d entries", maxMultiValueEntries)
	}
	for k, v := range values {
		key := strings.TrimSpace(k)
		if key == "" {
			return errors.New("multi-value keys must be non-empty")
		}
		if len(key) > maxMultiValueKeyBytes {
			return fmt.Errorf("multi-value key exceeds %d bytes", maxMultiValueKeyBytes)
		}
		if err := validateJSONValue(v); err != nil {
			return err
		}
	}
	return nil
}

func validateMultiValueMap(values map[string]interface{}) error {
	return validateJSONObject(values, true)
}

func marshalCanonicalJSON(parsed interface{}) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(parsed); err != nil {
		return "", errors.New("invalid JSON secret value")
	}
	out := strings.TrimSpace(buf.String())
	if err := validateSecretValueSize(out); err != nil {
		return "", err
	}
	return out, nil
}

func normalizeSecretPayload(req CreateSecretRequest, requireKey, requireValue bool) (normalizedSecretPayload, error) {
	var out normalizedSecretPayload

	if requireKey || strings.TrimSpace(req.Key) != "" {
		key, err := validateSecretKey(req.Key)
		if err != nil {
			return out, err
		}
		out.Key = key
	}

	if req.MultiValue != nil {
		if err := validateMultiValueMap(req.MultiValue); err != nil {
			return out, err
		}
		canonical, err := marshalCanonicalJSON(req.MultiValue)
		if err != nil {
			return out, err
		}
		out.Value = canonical
		out.IsMultiValue = true
		out.MultiValue = req.MultiValue
		return out, nil
	}

	if req.IsMultiValue {
		parsed, err := parseJSONSecret(req.Value)
		if err != nil {
			return out, err
		}
		if err := validateJSONValue(parsed); err != nil {
			return out, err
		}
		canonical, err := marshalCanonicalJSON(parsed)
		if err != nil {
			return out, err
		}
		out.Value = canonical
		out.IsMultiValue = true
		if obj, ok := jsonObjectFromValue(parsed); ok {
			if err := validateMultiValueMap(obj); err != nil {
				return out, err
			}
			out.MultiValue = obj
		}
		return out, nil
	}

	if requireValue && req.Value == "" {
		return out, errors.New("secret value is required")
	}
	if err := validateSecretValueSize(req.Value); err != nil {
		return out, err
	}

	// Accept pasted JSON objects/arrays as structured secrets even when the
	// client only sent a string value. Invalid JSON stays a plain string.
	trimmed := strings.TrimSpace(req.Value)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if parsed, err := parseJSONSecret(trimmed); err == nil {
			if err := validateJSONValue(parsed); err != nil {
				return out, err
			}
			canonical, err := marshalCanonicalJSON(parsed)
			if err != nil {
				return out, err
			}
			out.Value = canonical
			out.IsMultiValue = true
			if obj, ok := jsonObjectFromValue(parsed); ok {
				out.MultiValue = obj
			}
			return out, nil
		}
	}

	out.Value = req.Value
	return out, nil
}

func attachParsedSecretValue(resp *SecretResponse) {
	if resp == nil || resp.Value == "" {
		return
	}
	parsed, err := parseJSONSecret(resp.Value)
	if err != nil {
		return
	}
	if obj, ok := jsonObjectFromValue(parsed); ok {
		resp.MultiValue = obj
		if resp.IsMultiValue {
			return
		}
		// Surface structured JSON even for older secrets stored as a raw string.
		resp.IsMultiValue = true
	}
}

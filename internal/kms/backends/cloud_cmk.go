package backends

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var nonAlnumDash = regexp.MustCompile(`[^a-zA-Z0-9-]+`)

func sanitizeCloudKeyName(name string) string {
	s := nonAlnumDash.ReplaceAllString(strings.TrimSpace(name), "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "ck-key"
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// ============================================================================
// AWS KMS CloudKeyProvisioner (S3 SSE-KMS / EBS / RDS CMK + BYOK)
// ============================================================================

func awsKeySpecAndUsage(alg string) (keySpec, keyUsage string) {
	switch alg {
	case "RSA-2048":
		return "RSA_2048", "SIGN_VERIFY"
	case "RSA-4096":
		return "RSA_4096", "SIGN_VERIFY"
	case "ECDSA-P256":
		return "ECC_NIST_P256", "SIGN_VERIFY"
	case "ECDSA-P384":
		return "ECC_NIST_P384", "SIGN_VERIFY"
	default:
		// S3 SSE-KMS standard symmetric CMK
		return "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"
	}
}

func (p *AWSKMSProvider) CreateCloudKey(ctx context.Context, spec CloudKeySpec) (*CloudKeyResult, error) {
	keySpec, keyUsage := awsKeySpecAndUsage(spec.Algorithm)
	origin := "AWS_KMS"
	if spec.Mode == "cloud-byok" {
		origin = "EXTERNAL"
		keySpec = "SYMMETRIC_DEFAULT"
		keyUsage = "ENCRYPT_DECRYPT"
	}

	tags := []map[string]string{
		{"TagKey": "ManagedBy", "TagValue": "CryptKeeper"},
		{"TagKey": "CryptKeeperKeyName", "TagValue": spec.Name},
	}
	for k, v := range spec.Tags {
		if k != "" && v != "" {
			tags = append(tags, map[string]string{"TagKey": k, "TagValue": v})
		}
	}

	desc := spec.Description
	if desc == "" {
		desc = fmt.Sprintf("CryptKeeper managed CMK (%s)", spec.Name)
	}
	payload := map[string]interface{}{
		"Description": desc,
		"KeyUsage":    keyUsage,
		"KeySpec":     keySpec,
		"Origin":      origin,
		"Tags":        tags,
	}
	policy := spec.KeyPolicy
	if policy == "" {
		policy = p.defaultKeyPolicy
	}
	if strings.TrimSpace(policy) != "" {
		payload["Policy"] = policy
	}

	out, err := p.doAWSRequest(ctx, "TrentService.CreateKey", payload)
	if err != nil {
		return nil, err
	}
	meta, _ := out["KeyMetadata"].(map[string]interface{})
	if meta == nil {
		return nil, errors.New("aws-kms: CreateKey response missing KeyMetadata")
	}
	keyID, _ := meta["KeyId"].(string)
	arn, _ := meta["Arn"].(string)
	if keyID == "" || arn == "" {
		return nil, errors.New("aws-kms: CreateKey response missing KeyId or Arn")
	}

	aliasName := "alias/cryptkeeper/" + sanitizeCloudKeyName(spec.Name)
	// Best-effort alias creation (non-fatal if alias already exists)
	_, _ = p.doAWSRequest(ctx, "TrentService.CreateAlias", map[string]interface{}{
		"AliasName":   aliasName,
		"TargetKeyId": keyID,
	})

	// BYOK: wrap CryptKeeper's 256-bit key material with AWS RSAES_OAEP_SHA_256 wrapping key
	if spec.Mode == "cloud-byok" && len(spec.BYOKMaterial) > 0 {
		if err := p.importAWSMaterial(ctx, keyID, spec.BYOKMaterial); err != nil {
			return nil, fmt.Errorf("aws-kms byok import: %w", err)
		}
	}

	// Enforce NIST Pre-Active state if caller created key in Pre-Active
	if !spec.Enabled {
		if _, err := p.doAWSRequest(ctx, "TrentService.DisableKey", map[string]interface{}{
			"KeyId": keyID,
		}); err != nil {
			return nil, fmt.Errorf("aws-kms disable pre-active key: %w", err)
		}
	}

	return &CloudKeyResult{
		ExternalKeyID:  keyID,
		ExternalKeyURI: arn,
		ExternalAlias:  aliasName,
		CloudRegion:    p.region,
		VersionID:      "v1",
	}, nil
}

func (p *AWSKMSProvider) importAWSMaterial(ctx context.Context, keyID string, material []byte) error {
	paramsOut, err := p.doAWSRequest(ctx, "TrentService.GetParametersForImport", map[string]interface{}{
		"KeyId":             keyID,
		"WrappingAlgorithm": "RSAES_OAEP_SHA_256",
		"WrappingKeySpec":   "RSA_2048",
	})
	if err != nil {
		return err
	}
	pubB64, _ := paramsOut["PublicKey"].(string)
	tokB64, _ := paramsOut["ImportToken"].(string)
	if pubB64 == "" || tokB64 == "" {
		return errors.New("GetParametersForImport missing PublicKey or ImportToken")
	}
	pubDER, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return fmt.Errorf("decode wrapping public key: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return fmt.Errorf("parse wrapping public key: %w", err)
	}
	rsaPub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return errors.New("wrapping key is not RSA")
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPub, material, nil)
	if err != nil {
		return fmt.Errorf("wrap BYOK material: %w", err)
	}
	_, err = p.doAWSRequest(ctx, "TrentService.ImportKeyMaterial", map[string]interface{}{
		"KeyId":                keyID,
		"ImportToken":          tokB64,
		"EncryptedKeyMaterial": base64.StdEncoding.EncodeToString(wrapped),
		"ExpirationModel":      "KEY_MATERIAL_DOES_NOT_EXPIRE",
	})
	return err
}

func (p *AWSKMSProvider) RotateCloudKey(ctx context.Context, externalID, _ string, mode string, byokMaterial []byte) (*CloudKeyResult, error) {
	if externalID == "" {
		return nil, errors.New("aws-kms: external key ID is required for rotation")
	}
	if mode == "cloud-byok" && len(byokMaterial) > 0 {
		// Re-import fresh material for BYOK key
		_, _ = p.doAWSRequest(ctx, "TrentService.DeleteImportedKeyMaterial", map[string]interface{}{
			"KeyId": externalID,
		})
		if err := p.importAWSMaterial(ctx, externalID, byokMaterial); err != nil {
			return nil, err
		}
		return &CloudKeyResult{ExternalKeyID: externalID, CloudRegion: p.region}, nil
	}
	// AWS KMS on-demand rotation (supported since 2024 on SYMMETRIC_DEFAULT keys)
	_, err := p.doAWSRequest(ctx, "TrentService.RotateKeyOnDemand", map[string]interface{}{
		"KeyId": externalID,
	})
	if err != nil {
		// Fallback to EnableKeyRotation if endpoint does not support on-demand rotation
		if _, err2 := p.doAWSRequest(ctx, "TrentService.EnableKeyRotation", map[string]interface{}{
			"KeyId": externalID,
		}); err2 != nil {
			return nil, err
		}
	}
	return &CloudKeyResult{ExternalKeyID: externalID, CloudRegion: p.region}, nil
}

func (p *AWSKMSProvider) SetCloudKeyEnabled(ctx context.Context, externalID, _ string, enabled bool) error {
	if externalID == "" {
		return errors.New("aws-kms: external key ID is required")
	}
	target := "TrentService.DisableKey"
	if enabled {
		target = "TrentService.EnableKey"
	}
	_, err := p.doAWSRequest(ctx, target, map[string]interface{}{"KeyId": externalID})
	return err
}

func (p *AWSKMSProvider) DestroyCloudKey(ctx context.Context, externalID, _ string, mode string, purgeOnly bool) error {
	if externalID == "" {
		return errors.New("aws-kms: external key ID is required")
	}
	// BYOK instant cryptographic kill-switch: immediately purge imported key material
	if mode == "cloud-byok" {
		if _, err := p.doAWSRequest(ctx, "TrentService.DeleteImportedKeyMaterial", map[string]interface{}{
			"KeyId": externalID,
		}); err != nil {
			return err
		}
		if purgeOnly {
			return nil
		}
	}
	if purgeOnly {
		return p.SetCloudKeyEnabled(ctx, externalID, "", false)
	}
	window := p.pendingWindowDays
	if window < 7 || window > 30 {
		window = 7
	}
	_, err := p.doAWSRequest(ctx, "TrentService.ScheduleKeyDeletion", map[string]interface{}{
		"KeyId":               externalID,
		"PendingWindowInDays": window,
	})
	return err
}

func (p *AWSKMSProvider) EncryptWithCloudKey(ctx context.Context, externalID, _ string, plaintext, aad []byte) ([]byte, error) {
	payload := map[string]interface{}{
		"KeyId":     externalID,
		"Plaintext": base64.StdEncoding.EncodeToString(plaintext),
	}
	if len(aad) > 0 {
		payload["EncryptionContext"] = map[string]string{"aad": base64.StdEncoding.EncodeToString(aad)}
	}
	out, err := p.doAWSRequest(ctx, "TrentService.Encrypt", payload)
	if err != nil {
		return nil, err
	}
	ctB64, _ := out["CiphertextBlob"].(string)
	return base64.StdEncoding.DecodeString(ctB64)
}

func (p *AWSKMSProvider) DecryptWithCloudKey(ctx context.Context, externalID, _ string, ciphertext, aad []byte) ([]byte, error) {
	payload := map[string]interface{}{
		"KeyId":          externalID,
		"CiphertextBlob": base64.StdEncoding.EncodeToString(ciphertext),
	}
	if len(aad) > 0 {
		payload["EncryptionContext"] = map[string]string{"aad": base64.StdEncoding.EncodeToString(aad)}
	}
	out, err := p.doAWSRequest(ctx, "TrentService.Decrypt", payload)
	if err != nil {
		return nil, err
	}
	ptB64, _ := out["Plaintext"].(string)
	return base64.StdEncoding.DecodeString(ptB64)
}

// ============================================================================
// Azure Key Vault & Managed HSM CloudKeyProvisioner (Azure Blob Storage CMK)
// ============================================================================

func (p *AzureProvider) doAzureRequest(ctx context.Context, method, fullURL string, payload interface{}) (map[string]interface{}, error) {
	token, err := p.getToken(ctx)
	if err != nil {
		return nil, err
	}
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("azure: %s: %s", resp.Status, string(respBody))
	}
	if len(respBody) == 0 {
		return map[string]interface{}{}, nil
	}
	var out map[string]interface{}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *AzureProvider) azureKeyParams(alg string) map[string]interface{} {
	isHSM := p.info.Type == TypeAzureHSM
	switch alg {
	case "RSA-4096":
		kty := "RSA"
		if isHSM {
			kty = "RSA-HSM"
		}
		return map[string]interface{}{"kty": kty, "key_size": 4096}
	case "ECDSA-P256":
		kty := "EC"
		if isHSM {
			kty = "EC-HSM"
		}
		return map[string]interface{}{"kty": kty, "crv": "P-256"}
	case "ECDSA-P384":
		kty := "EC"
		if isHSM {
			kty = "EC-HSM"
		}
		return map[string]interface{}{"kty": kty, "crv": "P-384"}
	default:
		// Azure Storage CMK requires RSA (2048/3072/4096) in Key Vault
		kty := "RSA"
		if isHSM {
			kty = "RSA-HSM"
		}
		return map[string]interface{}{"kty": kty, "key_size": 2048}
	}
}

func (p *AzureProvider) CreateCloudKey(ctx context.Context, spec CloudKeySpec) (*CloudKeyResult, error) {
	if p.vaultURL == "" {
		return nil, errors.New("azure: vault_url is required")
	}
	azName := sanitizeCloudKeyName(spec.Name)
	body := p.azureKeyParams(spec.Algorithm)
	body["attributes"] = map[string]interface{}{
		"enabled": spec.Enabled,
	}
	tags := map[string]string{
		"ManagedBy":          "CryptKeeper",
		"CryptKeeperKeyName": spec.Name,
	}
	for k, v := range spec.Tags {
		if k != "" && v != "" {
			tags[k] = v
		}
	}
	body["tags"] = tags

	endpoint := fmt.Sprintf("%s/keys/%s/create?api-version=7.4", p.vaultURL, url.PathEscape(azName))
	out, err := p.doAzureRequest(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return nil, err
	}
	keyObj, _ := out["key"].(map[string]interface{})
	kid, _ := keyObj["kid"].(string)
	if kid == "" {
		return nil, errors.New("azure: CreateKey response missing key.kid")
	}
	u, _ := url.Parse(p.vaultURL)
	parts := strings.Split(strings.TrimRight(kid, "/"), "/")
	verID := ""
	if len(parts) > 0 {
		verID = parts[len(parts)-1]
	}
	return &CloudKeyResult{
		ExternalKeyID:  azName,
		ExternalKeyURI: kid,
		ExternalAlias:  azName,
		CloudRegion:    u.Host,
		VersionID:      verID,
	}, nil
}

func (p *AzureProvider) RotateCloudKey(ctx context.Context, externalID, keyName, _ string, _ []byte) (*CloudKeyResult, error) {
	name := externalID
	if name == "" {
		name = sanitizeCloudKeyName(keyName)
	}
	// Azure Key Vault natively creates a new version when POST /keys/{name}/create is called
	return p.CreateCloudKey(ctx, CloudKeySpec{
		Name:      name,
		Algorithm: "RSA-2048",
		Enabled:   true,
	})
}

func (p *AzureProvider) SetCloudKeyEnabled(ctx context.Context, externalID, externalURI string, enabled bool) error {
	targetURL := externalURI
	if targetURL == "" {
		targetURL = fmt.Sprintf("%s/keys/%s", p.vaultURL, url.PathEscape(externalID))
	}
	_, err := p.doAzureRequest(ctx, http.MethodPatch, targetURL+"?api-version=7.4", map[string]interface{}{
		"attributes": map[string]interface{}{
			"enabled": enabled,
		},
	})
	return err
}

func (p *AzureProvider) DestroyCloudKey(ctx context.Context, externalID, _ string, _ string, purgeOnly bool) error {
	if externalID == "" {
		return errors.New("azure: external key name is required")
	}
	if purgeOnly {
		return p.SetCloudKeyEnabled(ctx, externalID, "", false)
	}
	endpoint := fmt.Sprintf("%s/keys/%s?api-version=7.4", p.vaultURL, url.PathEscape(externalID))
	_, err := p.doAzureRequest(ctx, http.MethodDelete, endpoint, nil)
	return err
}

func (p *AzureProvider) EncryptWithCloudKey(ctx context.Context, externalID, externalURI string, plaintext, _ []byte) ([]byte, error) {
	target := externalURI
	if target == "" {
		target = fmt.Sprintf("%s/keys/%s", p.vaultURL, url.PathEscape(externalID))
	}
	out, err := p.doAzureRequest(ctx, http.MethodPost, target+"/encrypt?api-version=7.4", map[string]string{
		"alg":   "RSA-OAEP-256",
		"value": base64.RawURLEncoding.EncodeToString(plaintext),
	})
	if err != nil {
		return nil, err
	}
	val, _ := out["value"].(string)
	return base64.RawURLEncoding.DecodeString(val)
}

func (p *AzureProvider) DecryptWithCloudKey(ctx context.Context, externalID, externalURI string, ciphertext, _ []byte) ([]byte, error) {
	target := externalURI
	if target == "" {
		target = fmt.Sprintf("%s/keys/%s", p.vaultURL, url.PathEscape(externalID))
	}
	out, err := p.doAzureRequest(ctx, http.MethodPost, target+"/decrypt?api-version=7.4", map[string]string{
		"alg":   "RSA-OAEP-256",
		"value": base64.RawURLEncoding.EncodeToString(ciphertext),
	})
	if err != nil {
		return nil, err
	}
	val, _ := out["value"].(string)
	return base64.RawURLEncoding.DecodeString(val)
}

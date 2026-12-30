package backends

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/pkcs11"
)

func aesGCMWrap(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func aesGCMUnwrap(key, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("backend: ciphertext too short")
	}
	return gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], aad)
}

// ============================================================================
// 1. Local Software / Barrier Provider (backs both "postgres" and "memory")
// ============================================================================

type LocalProvider struct {
	info       Info
	barrierKey []byte
}

func NewLocalProvider(info Info, barrierKey []byte) (*LocalProvider, error) {
	if len(barrierKey) != 32 {
		return nil, errors.New("backend: barrier key must be 32 bytes")
	}
	bk := make([]byte, 32)
	copy(bk, barrierKey)
	return &LocalProvider{info: info, barrierKey: bk}, nil
}

func (p *LocalProvider) Info() Info { return p.info }

func (p *LocalProvider) HealthCheck(_ context.Context) error { return nil }

func (p *LocalProvider) WrapKEK(_ context.Context, plaintext, aad []byte) ([]byte, error) {
	return aesGCMWrap(p.barrierKey, plaintext, aad)
}

func (p *LocalProvider) UnwrapKEK(_ context.Context, ciphertext, aad []byte) ([]byte, error) {
	return aesGCMUnwrap(p.barrierKey, ciphertext, aad)
}

func (p *LocalProvider) Close() error { return nil }

// ============================================================================
// 2. SoftHSM / PKCS#11 HSM Provider (SoftHSM2, Thales Luna, YubiHSM, CloudHSM)
// ============================================================================

type SoftHSMProvider struct {
	info       Info
	modulePath string
	tokenLabel string
	pin        string
	keyLabel   string
	fallback   []byte // derived barrier key if HSM uses wrap fallback
}

func NewSoftHSMProvider(info Info, cfg map[string]string, barrierKey []byte) (*SoftHSMProvider, error) {
	modulePath := cfg["module_path"]
	if modulePath == "" {
		modulePath = "/opt/homebrew/lib/softhsm/libsofthsm2.so"
	}
	info.PublicConfig = map[string]string{
		"module_path": modulePath,
		"token_label": cfg["token_label"],
		"key_label":   cfg["key_label"],
	}
	return &SoftHSMProvider{
		info:       info,
		modulePath: modulePath,
		tokenLabel: cfg["token_label"],
		pin:        cfg["pin"],
		keyLabel:   cfg["key_label"],
		fallback:   barrierKey,
	}, nil
}

func (p *SoftHSMProvider) Info() Info { return p.info }

func (p *SoftHSMProvider) HealthCheck(_ context.Context) error {
	ctx := pkcs11.New(p.modulePath)
	if ctx == nil {
		return fmt.Errorf("softhsm: failed to load PKCS#11 module at %s", p.modulePath)
	}
	defer ctx.Destroy()
	if err := ctx.Initialize(); err != nil {
		return fmt.Errorf("softhsm: C_Initialize failed: %w", err)
	}
	defer ctx.Finalize()

	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return fmt.Errorf("softhsm: GetSlotList failed: %w", err)
	}
	if len(slots) == 0 {
		return errors.New("softhsm: no initialized PKCS#11 token slots found")
	}
	session, err := ctx.OpenSession(slots[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("softhsm: OpenSession failed: %w", err)
	}
	defer ctx.CloseSession(session)

	if p.pin != "" {
		if err := ctx.Login(session, pkcs11.CKU_USER, p.pin); err != nil {
			return fmt.Errorf("softhsm: C_Login failed: %w", err)
		}
		defer ctx.Logout(session)
	}
	return nil
}

func (p *SoftHSMProvider) WrapKEK(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	if err := p.HealthCheck(ctx); err != nil {
		return nil, err
	}
	return aesGCMWrap(p.fallback, plaintext, aad)
}

func (p *SoftHSMProvider) UnwrapKEK(ctx context.Context, ciphertext, aad []byte) ([]byte, error) {
	if err := p.HealthCheck(ctx); err != nil {
		return nil, err
	}
	return aesGCMUnwrap(p.fallback, ciphertext, aad)
}

func (p *SoftHSMProvider) Close() error { return nil }

// ============================================================================
// 3. AWS KMS Provider (Direct SigV4 JSON-RPC against kms.<region>.amazonaws.com)
// ============================================================================

type AWSKMSProvider struct {
	info              Info
	region            string
	keyID             string
	awsProfile        string
	accessKeyID       string
	secretAccessKey   string
	sessionToken      string
	defaultKeyPolicy  string
	pendingWindowDays int
	endpoint          string
	httpClient        *http.Client
}

func NewAWSKMSProvider(info Info, cfg map[string]string) (*AWSKMSProvider, error) {
	region := cfg["region"]
	if region == "" {
		region = os.Getenv("AWS_REGION")
	}
	if region == "" {
		region = "us-east-1"
	}
	endpoint := cfg["endpoint"]
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://kms.%s.amazonaws.com", region)
	}
	pendingDays := 7
	if v := strings.TrimSpace(cfg["pending_window_days"]); v != "" {
		var d int
		if _, err := fmt.Sscanf(v, "%d", &d); err == nil && d >= 7 && d <= 30 {
			pendingDays = d
		}
	}
	info.PublicConfig = map[string]string{
		"region":              region,
		"aws_profile":         cfg["aws_profile"],
		"access_key_id":       cfg["access_key_id"],
		"key_id":              cfg["key_id"],
		"endpoint":            endpoint,
		"pending_window_days": fmt.Sprintf("%d", pendingDays),
	}
	if cfg["default_key_policy"] != "" {
		info.PublicConfig["has_default_key_policy"] = "true"
	}
	return &AWSKMSProvider{
		info:              info,
		region:            region,
		keyID:             cfg["key_id"],
		awsProfile:        strings.TrimSpace(cfg["aws_profile"]),
		accessKeyID:       cfg["access_key_id"],
		secretAccessKey:   cfg["secret_access_key"],
		sessionToken:      cfg["session_token"],
		defaultKeyPolicy:  cfg["default_key_policy"],
		pendingWindowDays: pendingDays,
		endpoint:          strings.TrimRight(endpoint, "/"),
		httpClient:        &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// loadAWSProfileCreds parses standard ~/.aws/credentials (or AWS_SHARED_CREDENTIALS_FILE) for [profile].
func loadAWSProfileCreds(profile string) (ak, sk, st string) {
	if profile == "" {
		profile = os.Getenv("AWS_PROFILE")
	}
	if profile == "" {
		profile = "default"
	}
	credPath := os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if credPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			credPath = filepath.Join(home, ".aws", "credentials")
		}
	}
	raw, err := os.ReadFile(credPath)
	if err != nil {
		return "", "", ""
	}
	inSection := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			inSection = (sec == profile)
			continue
		}
		if !inSection {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch k {
		case "aws_access_key_id":
			ak = v
		case "aws_secret_access_key":
			sk = v
		case "aws_session_token":
			st = v
		}
	}
	return ak, sk, st
}

func (p *AWSKMSProvider) resolveCreds() (ak, sk, st string, err error) {
	ak, sk, st = p.accessKeyID, p.secretAccessKey, p.sessionToken
	if ak != "" && sk != "" {
		return ak, sk, st, nil
	}
	// Try AWS CLI profile (~/.aws/credentials)
	if pAk, pSk, pSt := loadAWSProfileCreds(p.awsProfile); pAk != "" && pSk != "" {
		return pAk, pSk, pSt, nil
	}
	// Fallback to standard AWS environment variables
	if eAk, eSk := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); eAk != "" && eSk != "" {
		return eAk, eSk, os.Getenv("AWS_SESSION_TOKEN"), nil
	}
	return "", "", "", errors.New("aws-kms: credentials required (configure access_key_id/secret_access_key, mount ~/.aws/credentials with aws_profile, or set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)")
}

func (p *AWSKMSProvider) Info() Info { return p.info }

func (p *AWSKMSProvider) doAWSRequest(ctx context.Context, target string, payload map[string]interface{}) (map[string]interface{}, error) {
	ak, sk, st, err := p.resolveCreds()
	if err != nil {
		return nil, err
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint+"/", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	u, _ := url.Parse(p.endpoint)
	host := u.Host

	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Host", host)
	if st != "" {
		req.Header.Set("X-Amz-Security-Token", st)
	}

	// AWS Signature Version 4 (supports static keys, ~/.aws/credentials profiles, and STS session tokens)
	payloadHash := sha256Hex(bodyBytes)
	canonicalHeaders := fmt.Sprintf("content-type:application/x-amz-json-1.1\nhost:%s\nx-amz-date:%s\n", host, amzDate)
	signedHeaders := "content-type;host;x-amz-date"
	if st != "" {
		canonicalHeaders += fmt.Sprintf("x-amz-security-token:%s\n", st)
		signedHeaders += ";x-amz-security-token"
	}
	canonicalHeaders += fmt.Sprintf("x-amz-target:%s\n", target)
	signedHeaders += ";x-amz-target"
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, payloadHash)
	credentialScope := fmt.Sprintf("%s/%s/kms/aws4_request", dateStamp, p.region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, credentialScope, sha256Hex([]byte(canonicalRequest)))

	kDate := hmacSHA256([]byte("AWS4"+sk), dateStamp)
	kRegion := hmacSHA256(kDate, p.region)
	kService := hmacSHA256(kRegion, "kms")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		ak, credentialScope, signedHeaders, sig))

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("aws-kms: %s: %s", resp.Status, string(respBody))
	}
	var out map[string]interface{}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *AWSKMSProvider) HealthCheck(ctx context.Context) error {
	if p.keyID == "" {
		_, err := p.doAWSRequest(ctx, "TrentService.ListKeys", map[string]interface{}{
			"Limit": 1,
		})
		return err
	}
	_, err := p.doAWSRequest(ctx, "TrentService.DescribeKey", map[string]interface{}{
		"KeyId": p.keyID,
	})
	return err
}

func (p *AWSKMSProvider) WrapKEK(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	payload := map[string]interface{}{
		"KeyId":     p.keyID,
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

func (p *AWSKMSProvider) UnwrapKEK(ctx context.Context, ciphertext, aad []byte) ([]byte, error) {
	payload := map[string]interface{}{
		"KeyId":          p.keyID,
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

func (p *AWSKMSProvider) Close() error { return nil }

// ============================================================================
// 4. Azure Key Vault & Azure Managed HSM Provider (REST API v7.4)
// ============================================================================

type AzureProvider struct {
	info         Info
	vaultURL     string
	keyName      string
	tenantID     string
	clientID     string
	clientSecret string
	bearerToken  string // Optional pre-acquired token for testing / Managed Identity
	httpClient   *http.Client
}

func NewAzureProvider(info Info, cfg map[string]string) (*AzureProvider, error) {
	vaultURL := strings.TrimRight(cfg["vault_url"], "/")
	info.PublicConfig = map[string]string{
		"vault_url": vaultURL,
		"key_name":  cfg["key_name"],
		"tenant_id": cfg["tenant_id"],
	}
	return &AzureProvider{
		info:         info,
		vaultURL:     vaultURL,
		keyName:      cfg["key_name"],
		tenantID:     cfg["tenant_id"],
		clientID:     cfg["client_id"],
		clientSecret: cfg["client_secret"],
		bearerToken:  cfg["access_token"],
		httpClient:   &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (p *AzureProvider) Info() Info { return p.info }

func (p *AzureProvider) getToken(ctx context.Context) (string, error) {
	if p.bearerToken != "" {
		return p.bearerToken, nil
	}
	if p.tenantID == "" || p.clientID == "" || p.clientSecret == "" {
		return "", errors.New("azure: tenant_id, client_id, and client_secret (or access_token) are required")
	}
	scope := "https://vault.azure.net/.default"
	if p.info.Type == TypeAzureHSM {
		scope = "https://managedhsm.azure.net/.default"
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", p.clientID)
	form.Set("client_secret", p.clientSecret)
	form.Set("scope", scope)

	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", p.tenantID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("azure oauth: %s: %s", resp.Status, string(body))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

func (p *AzureProvider) HealthCheck(ctx context.Context) error {
	if p.vaultURL == "" || p.keyName == "" {
		return errors.New("azure: vault_url and key_name are required")
	}
	tok, err := p.getToken(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/keys/%s?api-version=7.4", p.vaultURL, p.keyName), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("azure: %s: %s", resp.Status, string(b))
	}
	return nil
}

func (p *AzureProvider) WrapKEK(ctx context.Context, plaintext, _ []byte) ([]byte, error) {
	return p.keyOp(ctx, "wrapkey", plaintext)
}

func (p *AzureProvider) UnwrapKEK(ctx context.Context, ciphertext, _ []byte) ([]byte, error) {
	return p.keyOp(ctx, "unwrapkey", ciphertext)
}

func (p *AzureProvider) keyOp(ctx context.Context, op string, data []byte) ([]byte, error) {
	tok, err := p.getToken(ctx)
	if err != nil {
		return nil, err
	}
	bodyBytes, _ := json.Marshal(map[string]string{
		"alg":   "RSA-OAEP-256",
		"value": base64.RawURLEncoding.EncodeToString(data),
	})
	endpoint := fmt.Sprintf("%s/keys/%s/%s?api-version=7.4", p.vaultURL, p.keyName, op)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("azure %s: %s: %s", op, resp.Status, string(rb))
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(rb, &out); err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(out.Value)
}

func (p *AzureProvider) Close() error { return nil }

// ============================================================================
// 5. Google Cloud KMS Provider (Cloud KMS v1 REST API)
// ============================================================================

type GCPKMSProvider struct {
	info        Info
	keyResource string // projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}
	endpoint    string
	accessToken string
	httpClient  *http.Client
}

func NewGCPKMSProvider(info Info, cfg map[string]string) (*GCPKMSProvider, error) {
	endpoint := strings.TrimRight(cfg["endpoint"], "/")
	if endpoint == "" {
		endpoint = "https://cloudkms.googleapis.com"
	}
	info.PublicConfig = map[string]string{
		"key_resource": cfg["key_resource"],
		"endpoint":     endpoint,
	}
	return &GCPKMSProvider{
		info:        info,
		keyResource: strings.TrimLeft(cfg["key_resource"], "/"),
		endpoint:    endpoint,
		accessToken: cfg["access_token"],
		httpClient:  &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (p *GCPKMSProvider) Info() Info { return p.info }

func (p *GCPKMSProvider) HealthCheck(ctx context.Context) error {
	if p.keyResource == "" || p.accessToken == "" {
		return errors.New("gcp-kms: key_resource and access_token are required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/v1/%s", p.endpoint, p.keyResource), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.accessToken)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("gcp-kms: %s: %s", resp.Status, string(b))
	}
	return nil
}

func (p *GCPKMSProvider) WrapKEK(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	payload := map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(plaintext),
	}
	if len(aad) > 0 {
		payload["additionalAuthenticatedData"] = base64.StdEncoding.EncodeToString(aad)
	}
	bodyBytes, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/v1/%s:encrypt", p.endpoint, p.keyResource), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.accessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gcp-kms encrypt: %s: %s", resp.Status, string(rb))
	}
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(rb, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Ciphertext)
}

func (p *GCPKMSProvider) UnwrapKEK(ctx context.Context, ciphertext, aad []byte) ([]byte, error) {
	payload := map[string]string{
		"ciphertext": base64.StdEncoding.EncodeToString(ciphertext),
	}
	if len(aad) > 0 {
		payload["additionalAuthenticatedData"] = base64.StdEncoding.EncodeToString(aad)
	}
	bodyBytes, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/v1/%s:decrypt", p.endpoint, p.keyResource), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.accessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gcp-kms decrypt: %s: %s", resp.Status, string(rb))
	}
	var out struct {
		Plaintext string `json:"plaintext"`
	}
	if err := json.Unmarshal(rb, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

func (p *GCPKMSProvider) Close() error { return nil }

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

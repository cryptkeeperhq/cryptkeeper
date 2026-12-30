# Enterprise Day-1 Operations Runbook

This runbook walks through deploying and operating **CryptKeeper** in a production-grade Kubernetes HA environment from Day-0 bootstrap to Day-1 PKI, KMIP mTLS, Cloud CMKs, Governance Policies, and External WAL Anchoring.

---

## Step 1 — Deploy HA Cluster in Kubernetes

Always deploy into a dedicated namespace (`cryptkeeper`) with `env=production` and strong secrets (never use chart defaults).

### Option A: Zero-Disk-Key Mode (Recommended for High-Security Environments)
No `master.key` file is ever stored on disk or in a Kubernetes Secret.

```bash
helm upgrade --install cryptkeeper ./charts/cryptkeeper \
  --namespace cryptkeeper --create-namespace \
  --set env=production \
  --set replicaCount=2 \
  --set server.jwtKey="$(openssl rand -base64 48)" \
  --set postgres.password="$(openssl rand -base64 32)" \
  --set extraEnv.CRYPTKEEPER_ZERO_DISK_KEY=true \
  --set extraEnv.WAL_FAIL_CLOSED=true \
  --set extraEnv.KMIP_TLS_MODE=auto-pki \
  --set extraEnv.KMIP_SERVER_SANS="kmip.corp.internal,cryptkeeper.cryptkeeper.svc"
```

### Option B: Shared `master.key` Kubernetes Secret
```bash
kubectl create namespace cryptkeeper
kubectl create secret generic cryptkeeper-master-key \
  --from-file=master.key=./master.key -n cryptkeeper

helm upgrade --install cryptkeeper ./charts/cryptkeeper \
  --namespace cryptkeeper \
  --set env=production \
  --set replicaCount=2 \
  --set existingMasterKeySecret=cryptkeeper-master-key \
  --set server.jwtKey="$(openssl rand -base64 48)" \
  --set postgres.password="$(openssl rand -base64 32)"
```

Verify rollout:
```bash
kubectl get pods,endpoints,ingress -n cryptkeeper
```

---

## Step 2 — Bootstrap Initial Admin, OIDC/SSO & Shamir Barrier

1. Open the console UI (or `POST /api/register` once) to create the initial bootstrap administrator account. Once the first user exists, public `/register` is automatically disabled in production mode.
2. Sign in via the CLI (uses browser SSO/OIDC by default; stores `0600` credentials in `~/.cryptkeeper/credentials.json`):
   ```bash
   cryptkeeper-cli auth login --url https://cryptkeeper.corp.internal
   cryptkeeper-cli auth status
   ```
3. Configure **OIDC / SSO** under **Admin Settings → OIDC / SSO** (Entra ID, Okta, Google, Keycloak) with IdP group-to-role mappings so human operators sign in via corporate SSO.
4. Initialize **3-of-5 Shamir Barrier** under **Access & RBAC → Shamir Seal & Alerts** (optionally selecting a Cloud KMS/HSM backend for Auto-Unseal) and distribute the 5 shares offline to 5 custodians.

---

## Step 3 — Offline-Root CA → Corporate Issuing Sub-CA (Zero-Restart KMIP TLS)

Never put your Corporate Root CA private key inside CryptKeeper.

1. Generate an Intermediate CA keypair & PKCS#10 CSR inside CryptKeeper:
   ```bash
   cryptkeeper-cli pki intermediates csr \
     --name corp-issuing-subca \
     --cn "Corp CryptKeeper Issuing CA" \
     --org "Corp Inc" \
     --alg ECDSA-P384
   ```
2. Export the CSR, sign it offline with your air-gapped Corporate Root CA (`CA:TRUE, pathlen:0`), and upload the signed Intermediate cert + Root CA chain:
   ```bash
   cryptkeeper-cli pki intermediates activate <subca-id> \
     --cert-file signed-subca.pem \
     --chain-file corp-root-ca.pem
   ```
3. **Zero-Restart Hot-Swap:** Activating the Sub-CA immediately broadcasts `pki_ca_changed` across all HA pods. On the very next KMIP `:5696` TLS handshake, CryptKeeper automatically mints and serves a short-lived 30-day server certificate signed by `corp-issuing-subca` (with your `KMIP_SERVER_SANS`, auto-renewed at 7 days remaining).

---

## Step 4 — Onboard KMIP & PKCS#11 Clients (Deny-by-Default RBAC)

1. Issue a `kmip-client` certificate directly to disk:
   ```bash
   cryptkeeper-cli pki certs issue \
     --subca <subca-id> \
     --cn payments-kmip-01 \
     --profile kmip-client \
     --ttl 90 \
     --out-dir ./certs/payments-kmip-01
   ```
2. **Grant Scoped RBAC Access:** KMIP is deny-by-default. Bind the certificate's Common Name (`payments-kmip-01`) under **Access & RBAC → Role Bindings** (or via Terraform `cryptkeeper_role_binding`):
   - **Principal Type:** `mtls_cert`
   - **Principal ID:** `payments-kmip-01`
   - **Role:** `kms-operator`
   - **Resource Type:** `kms`
   - **Resource Patterns:** `payments-*`
   - **Actions:** `read, encrypt, decrypt, sign, verify`
3. Connect using `pkcs11-cryptkeeper` (`libckpkcs11`), `kmip-examples`, VMware vSAN, or MongoDB pointing at `kmip.corp.internal:5696` with `ca.pem` (your Corporate Root + Sub-CA chain).

---

## Step 5 — Provision AWS KMS / Azure Key Vault Cloud CMKs

1. Add your cloud backend under **Storage Backends → + Add Storage Backend** (`aws-kms` or `azure-kms` / `azure-hsm`).
2. Provision CMKs declaratively via [`terraform-provider-cryptkeeper`](https://github.com/cryptkeeperhq/terraform-provider-cryptkeeper) or CLI:
   ```bash
   cryptkeeper-cli kms create \
     --name prod-s3-analytics-cmk \
     --alg AES-256-GCM \
     --backend <aws-backend-id> \
     --mode cloud-native
   ```
3. Use the returned `external_ref` (AWS KMS ARN or Azure Key Vault URL) directly in S3 bucket SSE-KMS policies or Azure Storage encryption settings, while governing rotation, disable, and BYOK kill-switch centrally in CryptKeeper.

---

## Step 6 — Enforce Governance Policies & Global Module Toggles

Under **Admin Settings**:
- **Modules & Policies:** Disable any subsystems your environment does not use (`transform`, `sync`, `acme`, etc.) and keep **Enforce Dual-Control Quorum on Key Destroy** enabled.
- **Crypto Policies:** Set **Max Certificate TTL** (e.g. `90` days), **JWT Session TTL** (e.g. `8` hours), **Required Enterprise Tags** (`owner, app, env, cost_center`), and optionally **PQC-Only** or an explicit algorithm allowlist.

---

## Step 7 — Continuous WAL Integrity & External Head Anchoring

Configure `WAL_ANCHOR_WEBHOOK_URL` (e.g., an immutable S3 Object Lock Lambda or SIEM collector) so every WAL commit publishes an HMAC-authenticated `HeadAnchor` outside PostgreSQL.

Run scheduled verification in CI/CD or CronJob (exits non-zero on any tamper, truncation, or history rewrite):
```bash
# Snapshot anchor to external store
cryptkeeper-cli wal anchor > /secure-archive/wal-anchor.json

# Verify live chain against archived anchor
LSN=$(jq -r .lsn /secure-archive/wal-anchor.json)
HASH=$(jq -r .hash /secure-archive/wal-anchor.json)
cryptkeeper-cli wal verify --anchor-lsn "$LSN" --anchor-hash "$HASH"
```

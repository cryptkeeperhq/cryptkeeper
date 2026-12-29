# CryptKeeper

**CryptKeeper** is a modern, open-source **Post-Quantum Secrets Vault, Key Management as a Service (KMaaS), OASIS KMIP 1.4/2.1 Server, and Intermediate PKI** — built from first principles in Go and React/TypeScript with an encrypted, hash-chained Write-Ahead Log (WAL).

> **Status:** Active v2 development — designed for both Kubernetes cloud-native deployments and open-source self-hosting.

---

## Core Capabilities

### 1. Post-Quantum KMaaS (`internal/kms`)
- **Post-Quantum (NIST FIPS 203 & 204):** `ML-KEM-768`, `ML-KEM-1024`, Hybrid `X25519-ML-KEM-768`, `ML-DSA-65`, `ML-DSA-87`.
- **Classical:** `AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA256`, `Ed25519`, `ECDSA-P256/P384`, `RSA-2048/4096`.
- Full NIST/KMIP key lifecycle (`Pre-Active → Active → Deactivated → Compromised → Destroyed`), versioned rotation (`ck:v1:...`), BYOK import, and Cloud EKM / HYOK (`/api/ekm/v1/keys/{id}/wrap|unwrap`).

### 2. Pluggable Key Storage Backends (`internal/kms/backends`)
Select where key material lives or which HSM / Cloud KMS wraps your Key Encryption Keys (KEKs) — per key or per tenant:
- **Local:** `postgres` (default, envelope-encrypted + WAL) and `memory` (zero-disk ephemeral RAM).
- **HSM:** `softhsm` / PKCS#11 (SoftHSM2, Thales Luna, YubiHSM, AWS CloudHSM) and `azure-hsm` (Azure Managed HSM).
- **Cloud KMS:** `aws-kms`, `azure-kms` (Azure Key Vault), and `gcp-kms` (Google Cloud KMS).
- HSM & Cloud KMS backends wrap KEKs so hardware/cloud roots of trust protect even **Post-Quantum** keys.

### 3. OASIS KMIP 1.4 / 2.1 Server (`internal/kmip`)
- Native **TTLV binary protocol over TLS/mTLS** on port `5696` (strict mTLS verified dynamically against active PKI Sub-CAs + revocation lists).
- Broad operation coverage backed directly by the unified KMaaS key ring: `DiscoverVersions`, `Query`, `Create`, `CreateKeyPair`, `Register`, `Rekey`, `Locate`, `Get`, `GetAttributes`, `Activate`, `Revoke`, `Destroy`, `Encrypt`, `Decrypt`, `Sign`, `SignatureVerify`, and `MAC`.
- **Conformance & PQC Extension Note:** Full OASIS KMIP 2.1 profile conformance and third-party interop testing (e.g., PyKMIP) are in progress. Because OASIS KMIP 2.1 predates NIST FIPS 203/204, Post-Quantum (`ML-KEM`, `ML-DSA`) operations over KMIP are implemented as **CryptKeeper vendor extensions**, not standard OASIS KMIP 2.1 registrations.

### 4. Offline-Root PKI & Subordinate CAs (`internal/pki`)
- Keep your **Root CA offline externally**; CryptKeeper stores signed **Intermediate CAs** via:
  - **CSR Workflow:** Generate keypair inside CryptKeeper → export PKCS#10 CSR → sign externally → upload & activate.
  - **Import Workflow:** Import an externally signed Intermediate CA cert + key + chain.
  - **Quick Dev Sub-CA:** One-click local dev Sub-CA.
- Purpose-built issuance profiles (`kmip-client`, `mtls-access`, `tls-server`, `code-signing`, `custom`), **NIST FIPS 204 ML-DSA-65 Hybrid X.509 certificates**, CSR signing, revocation, live **RFC 5280 X.509 v2 CRLs**, and a built-in **RFC 8555 ACME v2** auto-enrollment server (`/acme/directory`).

### 5. Opt-In Transform Engine (`internal/transform`)
- Layered directly on top of your KMS keys:
  - **FPE (NIST SP 800-38G FF1 default + per-record tweak + PCI-DSS BIN/Last-4 preservation):** Format-preserving encryption for credit cards, SSNs, numeric & alphanumeric IDs.
  - **Blind Indexing (`blind-index`):** Keyed HMAC-SHA256 deterministic pseudonyms (`idx_...`) for exact-match DB queries on encrypted columns.
  - **Convergent & Expiring Tokenization:** Reversible `tok_...` opaque tokens with optional deterministic deduplication and TTL expiration.
  - **Masking, Batch/JSON Field Transform & LLM PII Guard:** Redact SSNs, cards, emails, and phones from free-text LLM prompts and re-hydrate responses via KMS.

### 6. Secrets Vault & Event-Driven External Sync (`internal/sync`)
- Versioned KV namespaces with envelope encryption.
- Per-namespace **External Secrets Sync** (HashiCorp Vault KV v2/v1, AWS SSM, Azure Key Vault, HTTP Webhooks) triggered immediately on secret **create, update, rotate, and delete**, plus a leader-only 5-minute retry reconciliation loop.

### 7. Encrypted WAL, Granular RBAC, OIDC/SSO, Quorum, Shamir Seal & Kubernetes HA
- **Encrypted WAL (`internal/wal`):** Append-only segmented log with CRC32-Castagnoli checksums, AES-256-GCM encryption bound to `LSN || PrevHash` AAD, SHA-256 hash chaining, `fsync` durability, and `/api/wal/verify`.
- **Granular Resource-Scoped RBAC & OIDC/SSO (`internal/models/rbac.go`, `internal/handlers/oidc.go`):** Scope users, `ck_tok_...` API tokens, and mTLS certs to specific secret namespace globs, KMS key prefixes, and actions; map Entra ID / Okta / Google / K8s OIDC groups directly to scoped bindings.
- **Pure-Go M-of-N Shamir Unseal, Auto-Unseal, Auto-Rotation & Dual-Control Quorum:** GF(256) Shamir barrier sharing, KMS/HSM auto-unseal, leader-only scheduled key rotation with Slack/Webhook alerts, and 2-person Quorum Approvals for destructive operations.
- **Kubernetes Native (`charts/cryptkeeper`, `cmd/agent`):** Production HA Helm Chart (Postgres StatefulSet, PodDisruptionBudget, Traefik Ingress, `/healthz` + `/readyz`) plus a zero-dependency **Sidecar / initContainer Agent** (`cryptkeeper-agent`) for syncing secrets and auto-enrolling ACME v2 PQC Hybrid TLS certs into pods.

---

## Quick Start (Local Development)

### Prerequisites
- **Go 1.25+**
- **Node.js 20+**
- **PostgreSQL 16+** (via Docker/Rancher Desktop or Homebrew)

### 1. Start PostgreSQL
```bash
docker compose up -d
```
*(Or via Homebrew: `brew install postgresql@17 && brew services start postgresql@17` and create role `postgres` with password `mysecretpassword` and database `cryptkeeper`.)*

### 2. Generate Local Dev TLS Certificates
```bash
cd scripts && ./generate_certificates.sh && cd ..
```

### 3. Run the CryptKeeper Server
`master.key` is auto-generated on first boot (gitignored).
```bash
go run ./cmd/cryptkeeper
```
Services started:
- **HTTPS REST API:** `https://localhost:8000` (`/healthz`, `/readyz`, `/metrics`, `/api/*`)
- **OASIS KMIP 1.4/2.1 Server (TLS/mTLS):** `localhost:5696`
- **gRPC Server:** `localhost:50051`

### 4. Run the Modern Console UI
```bash
cd cryptkeeper-ui
npm install
npm run dev
```
Open **http://localhost:3000** (includes context-aware **Learn & Guide** right sidebar and bottom **CLI Drawer**).

### 5. Use the CLI
```bash
go build -o cryptkeeper-cli ./cmd/cli

# Authenticate
./cryptkeeper-cli auth login -u admin -p <password>

# Post-Quantum KMS
./cryptkeeper-cli kms create --name prod-pqc --alg ML-KEM-768 --backend postgres
./cryptkeeper-cli kms list
./cryptkeeper-cli kms backends

# Versioned KV Secrets
./cryptkeeper-cli kv mkns /projects/payments
./cryptkeeper-cli kv put /projects/payments DB_URL "postgres://..."
./cryptkeeper-cli kv get /projects/payments DB_URL

# PKI, KMIP, Cluster & WAL
./cryptkeeper-cli pki intermediates
./cryptkeeper-cli kmip status
./cryptkeeper-cli cluster status
./cryptkeeper-cli wal verify
```

---

## Kubernetes Deployment (Helm & Sidecar Agent)

```bash
# Lint & install on Rancher Desktop / any Kubernetes cluster
helm lint charts/cryptkeeper
helm upgrade --install cryptkeeper charts/cryptkeeper --namespace cryptkeeper --create-namespace

# Run the lightweight sidecar / initContainer agent to inject secrets & ACME PQC certs
go build -o cryptkeeper-agent ./cmd/agent
./cryptkeeper-agent --once \
  --addr https://localhost:8000 \
  --token ck_tok_... \
  --namespaces /projects/foo \
  --acme-domains app.default.svc.cluster.local \
  --pqc-hybrid=true
```

---

## Repository Layout

```text
charts/cryptkeeper/   Production HA Helm Chart (Deployment, PDB, Postgres, UI, Ingress)
cmd/
  cryptkeeper/        Main server (HTTPS REST, ACME v2, KMIP :5696, gRPC :50051)
  cli/                CryptKeeper CLI (auth, kms, kv, pki, kmip, cluster, wal)
  agent/              Lightweight Kubernetes Secrets & ACME/PKI Sidecar Agent
config/               YAML + environment configuration loader
cryptkeeper-ui/       Vite + React 18 + TypeScript + Tailwind CSS console
internal/
  cluster/            Pluggable HA Coordinator (Postgres leases + LISTEN/NOTIFY)
  crypt/              Barrier & Tink envelope encryption
  db/                 PostgreSQL schema & queries
  fpe/                NIST FF3-1 FPE primitives
  handlers/           REST API, RBAC middleware, K8s probes
  kmip/               OASIS KMIP 1.4/2.1 TTLV codec & TLS/mTLS server
  kms/                Unified KMaaS + PQC engine & pluggable Storage Backends
  models/             Domain models (KMS, PKI, Transform, Sync, RBAC, Tenants)
  pki/                Offline-Root Intermediate CA, leaf issuance & signed CRLs
  sync/               Event-driven External Secrets Sync manager & worker
  transform/          Transform Engine (FPE, Masking, Tokenization)
  wal/                CRC32 + AEAD + SHA-256 hash-chained Write-Ahead Log
scripts/              Local dev TLS cert generator & Postgres init.sql
```

## License
[MIT License](LICENSE)

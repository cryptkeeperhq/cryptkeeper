# CryptKeeper

**CryptKeeper** is an open-source **Enterprise Key Management (KMaaS), Post-Quantum Cryptography, Multi-Cloud CMK, OASIS KMIP & PKCS#11, Offline-Root PKI, and Secrets Vault** platform — backed by a cluster-wide, tamper-evident **Encrypted Hash-Chained WAL**.

Designed for regulated enterprises and Kubernetes-native teams that need a single cryptographic control plane across on-prem HSMs, AWS KMS, Azure Key Vault, KMIP appliances, PKCS#11 workloads, and application secrets — without vendor lock-in.

---

## Core Capabilities

### 1. Unified Post-Quantum & Classical KMaaS (`internal/kms`)
- **Post-Quantum (NIST FIPS 203 & 204):** `ML-KEM-768`, `ML-KEM-1024`, Hybrid **X-Wing** (`X25519-ML-KEM-768`), `ML-DSA-65`, `ML-DSA-87`.
- **Classical:** `AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA256`, `Ed25519`, `ECDSA-P256/P384`, `RSA-2048/4096`.
- Full NIST/KMIP key lifecycle (`Pre-Active → Active → Deactivated → Compromised → Destroyed`), versioned rotation (`ck:v1:...`), scheduled auto-rotation, dual-control Quorum approvals for destruction, and Cloud EKM / HYOK (`/api/ekm/v1/keys/{id}/wrap|unwrap`).

### 2. Multi-Cloud CMK Orchestration & BYOK Kill-Switch (`internal/kms/backends`)
Provision and govern Customer-Managed Keys (CMKs) across clouds and HSMs from one API, UI, and KMIP interface:
- **Cloud-Native CMK Provisioning:** Create real CMKs in **AWS KMS** or **Azure Key Vault / Managed HSM** and return the live ARN or Key Vault URL (including over KMIP `x-ExternalKeyURI`) for S3 bucket policies, Azure Blob encryption, and cloud workloads — with Encrypt/Decrypt, rotation, disable, and scheduled deletion unified under CryptKeeper's lifecycle.
- **BYOK (Bring Your Own Key) & Kill-Switch:** Generate key material inside CryptKeeper, wrap and import it into AWS KMS / Azure Key Vault, and remotely purge cloud key material on demand while retaining the master copy.
- **Pluggable Storage Backends:** `postgres` (default, envelope-encrypted + WAL), `memory` (ephemeral RAM), `softhsm` / PKCS#11 (SoftHSM2, Thales Luna, YubiHSM, AWS CloudHSM), `aws-kms`, `azure-kms`, `azure-hsm`, and `gcp-kms`.

### 3. OASIS KMIP 1.2–2.1 mTLS Server & Native PKCS#11 Adapter (`internal/kmip`)
- Native **TTLV binary protocol over strict mTLS** on port `5696`, dynamically verifying client certificates against active PKI Sub-CAs and live RFC 5280 CRLs.
- **Zero-Restart Dynamic TLS (`kmip.tls_mode`):** Automatically hot-swaps KMIP server certificates whenever a Corporate/PKI Sub-CA is activated, disabled, or rotated across all HA replicas, with 30-day short-lived certs and automatic renewal (`tls_mode: static` also supported for `cert-manager`/mounted secrets).
- Full operation coverage: `DiscoverVersions`, `Query`, `Create`, `CreateKeyPair`, `Register`, `Rekey`, `Locate`, `Get` (X.509 SPKI public keys), `GetAttributes`, `Activate`, `Revoke`, `Destroy`, `Encrypt`, `Decrypt`, `Sign`, `SignatureVerify`, and `MAC` — honoring explicit `CryptographicParameters` (PKCS1v15, PSS, OAEP, raw GCM IV/AAD/tag, CBC-PAD, `DigestedData`).
- **Verified Interoperability:** Tested live against our 12-test independent **PyKMIP OASIS Conformance Suite** (`cryptkeeperhq/kmip-examples`) and pure-Rust **PKCS#11 v2.40 adapter** (`cryptkeeperhq/pkcs11-cryptkeeper`) with `pkcs11-tool` and standalone OpenSSL.
- **PQC Extension Note:** Because OASIS KMIP 2.1 predates NIST FIPS 203/204, Post-Quantum (`ML-KEM`, `ML-DSA`) operations over KMIP are exposed as documented CryptKeeper vendor extensions.

### 4. Offline-Root Intermediate PKI & ACME v2 (`internal/pki`)
- Keep your **Root CA air-gapped externally**; CryptKeeper operates as your issuing Intermediate CA via:
  - **Offline-Root CSR Workflow:** Generate Sub-CA keypair inside CryptKeeper → export PKCS#10 CSR → sign with corporate offline Root CA → upload & activate.
  - **Import Workflow:** Import an externally signed Intermediate CA cert + key + chain.
  - **Quick Dev Sub-CA:** One-click local dev authority.
- Full Sub-CA lifecycle management (**Activate**, **Disable/Enable**, **Delete**), issuance profiles (`kmip-client`, `mtls-access`, `tls-server`, `code-signing`, `custom`), **NIST FIPS 204 ML-DSA-65 Hybrid X.509 certificates**, live **RFC 5280 CRLs**, and built-in **RFC 8555 ACME v2** (JWS `ES256`/`ES384`/`RS256`/`EdDSA` + External Account Binding for stock Kubernetes `cert-manager`, `certbot`, and `lego`).

### 5. Secrets Vault, External Sync & Transform Engine v2 (`internal/transform`, `internal/sync`)
- **Versioned KV Secrets Vault, Bulk Ingestion & Dynamic DB Credentials:** Envelope-encrypted namespaces with enterprise metadata tags, bulk namespace bundle (`GET /api/secrets/bundle` for ESO `dataFrom.extract` and `cryptkeeper-cli run --path ... -- <cmd>`), event-driven **External Secrets Sync** (HashiCorp Vault, AWS SSM, Azure Key Vault, Webhooks), and **Dynamic Short-Lived PostgreSQL Credentials** (`POST /api/db/roles/{name}/creds`) scoped to isolated application schemas with automatic lease revocation.
- **Transform Engine v2:**
  - **NIST SP 800-38G FF1 FPE** (per-record tweak + PCI-DSS BIN/Last-4 preservation) for credit cards, SSNs, numeric, and alphanumeric IDs.
  - **Blind Indexing (`blind-index`):** Keyed HMAC-SHA256 deterministic pseudonyms (`idx_...`) for exact-match queries on encrypted columns.
  - **Convergent & Expiring Tokenization:** Reversible `tok_...` opaque tokens with optional deduplication and TTL.
  - **Masking, Batch/JSON Field Transform & LLM PII Guard:** Redact PII from LLM prompts and re-hydrate responses via KMS.

### 6. Tamper-Evident Encrypted WAL, Governance & Enterprise Integrations
- **Cluster-Wide Encrypted Hash-Chained WAL (`internal/wal`):** PostgreSQL advisory-lock-serialized global ledger where every mutation is CRC32-Castagnoli checksummed, AES-256-GCM encrypted (AAD bound to `LSN || PrevHash`), and SHA-256 hash-chained across all HA replicas, verifiable via `POST /api/wal/verify` or `cryptkeeper-cli wal verify`.
- **CMDB Inventory & CycloneDX 1.6 CBOM:** Normalized cryptographic asset inventory (`/api/inventory/v1/assets`) and **CycloneDX 1.6 CBOM** (`/api/inventory/v1/cbom`) with arbitrary enterprise metadata tags (`app`, `owner`, `env`, `cost_center`, `asset_id`) on keys, certificates, and secret namespaces.
- **SIEM & Signed Event Webhooks (`internal/siem`, `internal/webhooks`):** Real-time HMAC-SHA256 signed webhooks on key/cert/secret events plus OCSF, CEF, and JSON audit streaming/export.
- **OIDC/SSO, Workload Identity Federation, Granular RBAC, Admin Control Plane, Quorum & Shamir Seal:** Entra ID / Okta / Google OIDC with group-to-role mapping, **Workload Identity Federation** (`POST /api/auth/workload/login` for Kubernetes ServiceAccount & GitHub Actions OIDC JWTs — zero static `ck_...` tokens), deny-by-default resource-scoped RBAC across REST and KMIP, global Admin Control Plane module toggles & Crypto Governance Policies, service-enforced 2-person Quorum destruction, M-of-N Shamir barrier sealing, **OpenAPI 3.1** (`/api/openapi.json`), and a zero-dependency **Go SDK (`pkg/client`)** with client-side DEK-cached envelope encryption.

> **Security Posture:** CryptKeeper enforces deny-by-default REST & KMIP RBAC (guarded by automated route tests), real M-of-N Shamir barrier sealing across KMS, PKI, Secrets (Tink), and KMIP (with optional `CRYPTKEEPER_ZERO_DISK_KEY=true` / `CRYPTKEEPER_START_SEALED=true` boot modes), service-enforced dual-control quorum on key destruction, external WAL head anchoring (`WAL_ANCHOR_FILE` / `WAL_ANCHOR_WEBHOOK_URL` / `GET /api/wal/anchor` + `wal verify --anchor-lsn`), fail-closed WAL (`WAL_FAIL_CLOSED=true`), and production secret guardrails. See [SECURITY.md](SECURITY.md) for the full threat model and [RUNBOOK.md](RUNBOOK.md) for the Enterprise Day-1 Operations Guide.

---

## Ecosystem Repositories

| Repository | Purpose |
|---|---|
| [`cryptkeeperhq/cryptkeeper`](https://github.com/cryptkeeperhq/cryptkeeper) | Core server (HTTPS REST, KMIP `:5696`, gRPC), Web Console, CLI (`cryptkeeper-cli`), K8s Sidecar Agent, and Production Helm Chart. |
| [`cryptkeeperhq/pkcs11-cryptkeeper`](https://github.com/cryptkeeperhq/pkcs11-cryptkeeper) | Pure-Rust PKCS#11 v2.40 shared library (`libckpkcs11`) translating Cryptoki calls to CryptKeeper KMIP over mTLS (zero OpenSSL linkage) for NGINX, OpenSSL, Java `keytool`, and `pkcs11-tool`. |
| [`cryptkeeperhq/kmip-examples`](https://github.com/cryptkeeperhq/kmip-examples) | Go & Python KMIP client examples plus the 12-test independent **PyKMIP OASIS Conformance Suite**. |
| [`cryptkeeperhq/go-pkcs11-sample`](https://github.com/cryptkeeperhq/go-pkcs11-sample) | Go `miekg/pkcs11` sample application exercising `libckpkcs11` against CryptKeeper. |
| [`cryptkeeperhq/terraform-provider-cryptkeeper`](https://github.com/cryptkeeperhq/terraform-provider-cryptkeeper) | Terraform Provider for provisioning PQC/Classical keys, AWS/Azure Cloud CMKs (exposing ARNs/URLs), Secret Namespaces, and RBAC bindings as code. |

---

## Quick Start

### 1. Start Dependencies & Server (Local Dev)
```bash
# Start PostgreSQL
docker compose up -d

# Generate local dev TLS certificates
cd scripts && ./generate_certificates.sh && cd ..

# Run CryptKeeper server (auto-generates master.key in dev mode)
go run ./cmd/cryptkeeper
```
Services started:
- **HTTPS REST API & OpenAPI 3.1:** `https://localhost:8000` (`/healthz`, `/readyz`, `/metrics`, `/api/openapi.json`, `/api/*`)
- **OASIS KMIP Server (mTLS):** `localhost:5696`

### 2. Run the Web Console
```bash
cd cryptkeeper-ui
npm install && npm run dev
```
Open **http://localhost:3000** (Dark & Light themes, `Cmd+K` command palette, contextual Guide sidebar, and built-in CLI Drawer).

### 3. Use `cryptkeeper-cli`
```bash
go build -o cryptkeeper-cli ./cmd/cli

# Browser sign-in (works with SSO/OIDC & local accounts; saves 0600 credentials in ~/.cryptkeeper/credentials.json)
./cryptkeeper-cli auth login --url http://cryptkeeper.local

# Headless / CI-CD sign-in with a Machine Service Token (created in Access & RBAC -> Service Tokens)
./cryptkeeper-cli auth login --url http://cryptkeeper.local --token ck_...

# Post-Quantum & Cloud CMK keys
./cryptkeeper-cli kms create --name prod-pqc --alg ML-KEM-768
./cryptkeeper-cli kms list
./cryptkeeper-cli kms backends

# Versioned KV Secrets
./cryptkeeper-cli secrets namespace create /projects/payments
./cryptkeeper-cli secrets put /projects/payments db_pass "s3cr3t"
./cryptkeeper-cli secrets get /projects/payments db_pass --raw

# PKI, WAL Integrity, CBOM & Cluster HA
./cryptkeeper-cli pki intermediates list
./cryptkeeper-cli pki certs issue --subca <id> --cn app-01 --profile kmip-client --out-dir ./certs
./cryptkeeper-cli wal verify
./cryptkeeper-cli inventory cbom -o json
./cryptkeeper-cli cluster status
```

---

## Kubernetes HA Deployment (Helm & Sidecar Agent)

```bash
# Lint templates (validates dev & production security guardrails)
make helm-lint

# Deploy HA cluster into the cryptkeeper namespace with a shared master.key Secret
kubectl create secret generic cryptkeeper-master-key \
  --from-file=master.key=./master.key -n cryptkeeper

helm upgrade --install cryptkeeper ./charts/cryptkeeper \
  --namespace cryptkeeper --create-namespace \
  --set env=development \
  --set existingMasterKeySecret=cryptkeeper-master-key

# Optional: Kubernetes Sidecar / initContainer Agent for secrets & ACME PQC cert injection
go build -o cryptkeeper-agent ./cmd/agent
./cryptkeeper-agent --once \
  --addr https://cryptkeeper.cryptkeeper.svc:8000 \
  --token ck_... \
  --namespaces /projects/app \
  --acme-domains app.default.svc.cluster.local \
  --pqc-hybrid=true
```

> **Production Guardrails:** When `env=production`, both Helm and the Go server refuse to start with default JWT/Postgres credentials, without a shared `master.key` when `replicaCount > 1`, or with a throwaway bootstrap KMIP cert when `kmip.tls_mode=auto-pki`.

---

## Repository Layout

```text
charts/cryptkeeper/   Production HA Helm Chart (Deployment, PDB, Postgres, UI, Ingress)
cmd/
  cryptkeeper/        Main server (HTTPS REST :8000, ACME v2, KMIP :5696, gRPC :50051)
  cli/                cryptkeeper-cli (browser SSO auth, kms, secrets, pki, transform, wal, inventory)
  agent/              Kubernetes Secrets & ACME/PKI Sidecar Agent
config/               YAML + environment configuration loader & production validator
cryptkeeper-ui/       Web Console UI
internal/
  cluster/            Pluggable HA Coordinator (Postgres leases + LISTEN/NOTIFY)
  crypt/              Barrier & Tink envelope encryption
  db/                 PostgreSQL schema & queries
  handlers/           REST API, RBAC, OIDC, CMDB/CBOM, dynamic KMIP TLS, K8s probes
  kmip/               OASIS KMIP 1.2–2.1 TTLV codec & mTLS server
  kms/                Unified KMaaS + PQC engine, Cloud CMK/BYOK & pluggable Storage Backends
  models/             Domain models (KMS, PKI, Transform, Sync, RBAC, Tenants, Webhooks)
  pki/                Offline-Root Intermediate CA, leaf issuance, ACME v2 & signed CRLs
  siem/               OCSF / CEF / JSON SIEM exporter & async forwarder
  sync/               Event-driven External Secrets Sync manager
  transform/          Transform Engine v2 (NIST FF1 FPE, Blind Index, Masking, Tokenization, PII Guard)
  wal/                Cluster-wide Postgres + node-local CRC32/AEAD/SHA-256 Encrypted WAL
  webhooks/           HMAC-SHA256 signed event webhook dispatcher
Makefile              Canonical test, build, Docker, Helm, and K8s deployment targets
```

## License
[MIT License](LICENSE)

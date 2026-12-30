# Security Policy & Threat Model

## Vulnerability Disclosure

If you discover a security vulnerability in CryptKeeper or any repository in `github.com/cryptkeeperhq`, please **do not** open a public GitHub issue.

- Report privately via **GitHub Security Advisories** (`Security → Advisories → Report a vulnerability`) on the affected repository.
- Include reproduction steps, affected component/version, and impact assessment.
- We aim to acknowledge reports within 48 hours and publish coordinated fixes with advisories.

---

## Cryptographic Primitives

| Domain | Primitives & Standards |
|---|---|
| **Post-Quantum KEM** | NIST FIPS 203 `ML-KEM-768`, `ML-KEM-1024` (Go stdlib `crypto/mlkem`) |
| **Hybrid KEM** | **X-Wing** (`X25519` + `ML-KEM-768`, binding both ciphertexts & public keys) |
| **Post-Quantum Signatures** | NIST FIPS 204 `ML-DSA-65`, `ML-DSA-87` (Cloudflare CIRCL) |
| **Classical KMS** | `AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA256`, `Ed25519`, `ECDSA-P256/P384` (SHA-256/SHA-384), `RSA-2048/4096` (PKCS1v15, PSS, OAEP) |
| **Secrets Vault** | Google Tink AES-256-GCM envelope encryption (Master Barrier → Per-Namespace Keyset → Per-Secret DEK) |
| **Transform Engine v2** | NIST SP 800-38G **FF1** FPE (per-record tweak), HMAC-SHA256 Blind Indexing, Convergent/Expiring Tokenization |
| **Barrier Secret Sharing** | Pure-Go GF(256) M-of-N Shamir Secret Sharing wrapping the active barrier keyset with AES-256-GCM |
| **Audit Ledger (WAL)** | CRC32-Castagnoli + AES-256-GCM (`AAD = LSN \|\| PrevHash`) + SHA-256 hash chain + HMAC-SHA256 external Head Anchors |
| **Transport & Protocol** | TLS 1.2+ HTTPS REST (`:8000`), strict mTLS OASIS KMIP 1.2–2.1 (`:5696`) with live RFC 5280 CRL verification, pure-Rust `rustls` PKCS#11 adapter (zero OpenSSL linkage) |

---

## Security Controls & Trust Boundaries

1. **Deny-by-Default Authorization (REST & KMIP):**
   - Every non-public REST route requires JWT or hashed `ck_...` Service Token authentication and RBAC authorization. `TestAllRoutesRequireAuthOrAllowlist` walks the entire `mux.Router` in CI to catch unguarded endpoints.
   - Every KMIP operation (`Create`, `Locate`, `Get`, `Encrypt`, `Decrypt`, `Sign`, `Verify`, `Rekey`, `Activate`, `Revoke`, `Destroy`) maps to a KMS RBAC action and checks the client certificate's Common Name (`mtls_cert` binding) against resource patterns — deny by default.
   - User and group management (`/api/users`, `/api/groups`) requires `system:admin`; usernames are enforced case-insensitively unique; unauthenticated `/register` cannot claim `admin` or register in production once an initial user exists.

2. **Real Cryptographic Barrier & Zero-Disk-Key Boot:**
   - Sealing (`POST /api/admin/seal`) zeroes in-memory barrier keys in **KMS**, **PKI**, and **Secrets Vault (Tink)**, persists `sealed=true` in PostgreSQL, broadcasts `vault_sealed` to all HA replicas, and rejects all REST (`503`) and KMIP (`PermissionDenied`) requests until M-of-N Shamir or Cloud KMS/HSM Auto-Unseal restores the barrier.
   - With `CRYPTKEEPER_ZERO_DISK_KEY=true`, no cleartext `master.key` file is ever read from or written to disk; the barrier keyset is generated in RAM, wrapped under the Shamir KEK in PostgreSQL, and unwrapped into RAM on unseal or Cloud KMS Auto-Unseal.

3. **Service-Enforced Dual-Control Quorum:**
   - When `quorum_destroy` is enabled in the Admin Control Plane (default `true`), `kms.Service.SetKeyState(..., Destroyed)` rejects direct destruction across REST, KMIP, and CLI with `ErrQuorumRequired` (`403`).
   - Only `DestroyKeyWithQuorum` — claimed atomically in PostgreSQL by a second distinct administrator — can destroy key material.

4. **Tamper-Evident WAL & Tail-Truncation Detection:**
   - Cluster-wide PostgreSQL WAL appends are serialized via `pg_advisory_xact_lock`, preventing forked chains across HA replicas.
   - External Head Anchoring (`WAL_ANCHOR_FILE`, `WAL_ANCHOR_WEBHOOK_URL`, `GET /api/wal/anchor`) pairs with `POST /api/wal/verify` (`expected_min_lsn`, `expected_hash`) and `cryptkeeper-cli wal verify --anchor-lsn ... --anchor-hash ...` to detect both tail truncation and history rewrites.
   - `WAL_FAIL_CLOSED=true` aborts mutations if the WAL cannot persist the audit record.

5. **Production Deployment Guardrails:**
   - Both Helm chart rendering (`env=production`) and Go server startup refuse default/weak JWT keys, default PostgreSQL passwords, HA replicas without a shared barrier, and silent self-signed KMIP bootstrap fallback (`kmip.tls_mode=auto-pki`).

---

## Threat Model & Honest Limitations

| Threat | Mitigation | Residual Risk / Operational Requirement |
|---|---|---|
| **Compromised Database (read-only)** | All key material, secrets, backend credentials, and WAL payloads are encrypted at rest under barrier / HSM / Cloud KMS KEKs. | Protect the Shamir shares / Auto-Unseal Cloud KMS IAM role / `master.key` Secret separately from DB credentials. |
| **Compromised Database (read-write / tail truncation)** | Hash chain + CRC32 + AEAD detects any modification or middle deletion; External Head Anchors detect tail truncation. | Operators **must** archive Head Anchors (`WAL_ANCHOR_WEBHOOK_URL` or `wal anchor` cron) to an independent immutable store (e.g. S3 Object Lock or external SIEM). |
| **Low-privilege user or rogue KMIP client** | Deny-by-default REST & KMIP RBAC; legacy unguarded `/api/certificates` and `/api/approles` endpoints removed. | Scope `ck_...` Service Tokens and `mtls_cert` bindings to specific key/namespace patterns; revoke compromised certs via Sub-CA CRL. |
| **Single rogue administrator** | Service-enforced dual-control quorum blocks single-admin key destruction; all admin changes are WAL-audited. | Require at least two distinct admin accounts (or OIDC SSO admin group) and enable `quorum_destroy`. |
| **Host memory inspection while unsealed** | `CRYPTKEEPER_ZERO_DISK_KEY=true` keeps cleartext master material off disk; `Seal()` zeroes in-memory barrier keys. | As with any software KMS/Vault, root access to a live unsealed pod's memory can inspect active keys. Use Cloud KMS / HSM backends (`aws-kms`, `azure-hsm`, `softhsm`) for non-exportable hardware roots. |
| **Independent Security Audit** | Automated Go race tests, route-auth guard tests, PyKMIP conformance, and OpenSSL verification run in CI. | **CryptKeeper has not yet undergone an independent third-party cryptographic or penetration audit.** Evaluate accordingly before storing regulated production secrets. |

# CryptKeeper Roadmap

This roadmap tracks the remaining enterprise-hardening, governance, IaC, and distribution milestones for **CryptKeeper**.

---

## Phase 1 — Core Security Last Mile *(Completed)*
- [x] **Zero-Disk-Key Boot (`CRYPTKEEPER_ZERO_DISK_KEY=true`):** Boot from Shamir-wrapped or Cloud KMS / HSM auto-unsealed barrier stored in PostgreSQL without requiring a cleartext `master.key` file on disk.
- [x] **Fail-Closed WAL Mode (`WAL_FAIL_CLOSED=true`):** Abort mutations when the encrypted WAL cannot persist the audit record, eliminating fail-open auditing.
- [x] **Clear Dependabot Alert #50:** Upgraded `github.com/go-pg/pg/v10` from `v10.13.0` to `v10.15.0`.

## Phase 2 — Enterprise Governance & Crypto Policy Guardrails *(Completed)*
- [x] **Crypto Policy Engine (Admin Settings):** Enforces allowed key algorithm lists, PQC-only mode, maximum certificate TTLs, and mandatory enterprise metadata tags (`owner`, `app`, `env`) across KMS, PKI, and Secrets Vault.
- [x] **Audit & Compliance Controls:** Configurable JWT session TTL (`1–720h`) persisted cluster-wide and WAL-audited.

## Phase 3 — GitOps / IaC & Kubernetes Workload Integration *(Completed)*
- [x] **External Secrets Operator (ESO) Integration:** Added ready-to-apply ESO `SecretStore` + `ExternalSecret` webhook manifests in `charts/cryptkeeper/examples/external-secrets-operator/`.
- [x] **Terraform Provider (`cryptkeeperhq/terraform-provider-cryptkeeper`):** Published official Terraform Plugin Framework provider (`cryptkeeper_kms_key` with Cloud CMK ARN/URL output, `cryptkeeper_secret_namespace`, `cryptkeeper_role_binding`, `data.cryptkeeper_secret`).

## Phase 4 — Security Architecture & Enterprise Day-1 Runbook *(Completed)*
- [x] **`SECURITY.md` & Threat Model:** Documented cryptographic primitives, trust boundaries, enforced controls, residual risks, and private vulnerability disclosure.
- [x] **Enterprise Day-1 Runbook (`RUNBOOK.md`):** Step-by-step operations guide from Zero-Disk-Key K8s HA bootstrap → Offline-Root Sub-CA → KMIP mTLS RBAC → AWS/Azure CMKs → External WAL Head Anchoring.

## Phase 5 — White-Labeling & Branding *(Deferred until UI refinement)*
- [ ] **Admin Settings → Branding:** Custom organization name, logo URL, login classification banner, and compliance footer persisted cluster-wide.

## Phase 6 — Release Distribution & Supply Chain *(Completed)*
- [x] **Automated GitHub Releases (`.github/workflows/release.yml`):** Cross-compiled binaries (`cryptkeeper`, `cryptkeeper-cli`, `cryptkeeper-agent` for Linux/macOS/Windows) with SHA-256 checksums, CycloneDX SBOM (`syft`), and keyless `cosign` signatures.
- [x] **GHCR Multi-Arch Images, OCI Helm Chart & Homebrew Formula:** Publishes signed `linux/amd64` + `linux/arm64` server/UI images, pushes `oci://ghcr.io/cryptkeeperhq/charts/cryptkeeper`, and ships `packaging/homebrew/cryptkeeper-cli.rb`.

## Phase 7 — Application & Infrastructure Integrations *(Completed)*
- [x] **7.1 Real RFC 8555 ACME v2 (JWS + EAB + PostgreSQL HA):** Full JWS (`ES256`/`ES384`/`RS256`/`EdDSA`) + External Account Binding (EAB) + `POST-as-GET` + `cert-manager` `ClusterIssuer` manifest (`charts/cryptkeeper/examples/cert-manager/`) so stock Kubernetes `cert-manager`, `certbot`, and `lego` enroll directly against CryptKeeper PKI.
- [x] **7.2 Workload Identity Federation (Zero-Secret Auth):** `POST /api/auth/workload/login` validating Kubernetes Projected ServiceAccount JWTs and GitHub Actions OIDC JWTs via JWKS against admin-managed Trust Rules (`/api/access/workload-rules`) to mint short-lived scoped tokens without static `ck_...` secrets.
- [x] **7.3 Bulk Secrets Ingestion & Developer Ergonomics:** `GET /api/secrets/bundle` (enabling ESO `dataFrom.extract`), `cryptkeeper-cli run --path ... -- <cmd>` in-memory env injection, and hardened `cryptkeeper-agent` (`--insecure=false` default, `--workload-rule` K8s SA JWT auth).
- [x] **7.4 OpenAPI 3.1 Spec & Go Client SDK:** Serves `/api/openapi.json` and ships `pkg/client` Go SDK with built-in KMS envelope encryption (cached DEKs), Workload Identity login, Secrets Vault bulk fetch, and Dynamic DB credentials.
- [x] **7.5 Dynamic Short-Lived Database Credentials:** Lease-tracked ephemeral PostgreSQL role minting (`POST /api/db/roles/{name}/creds`) with automatic `VALID UNTIL` expiration and leader-driven revocation reaper.

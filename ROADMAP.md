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

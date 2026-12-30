# AGENTS.md — CryptKeeper Engineering & Operations Guide

This file defines the architecture, non-negotiable invariants, and deployment rules for AI coding agents and human contributors working on **CryptKeeper** (`github.com/cryptkeeperhq/cryptkeeper`).

Read this before modifying code, Helm charts, or Kubernetes deployments.

---

## 1. Repository Map & Sibling Repos

All CryptKeeper repositories live under `/Users/vishal/go/src/github.com/cryptkeeperhq/` (org: `github.com/cryptkeeperhq`):

| Repo | Language | Purpose |
|---|---|---|
| `cryptkeeper` | Go + React/TS | Core server: PQC/Classical KMaaS, OASIS KMIP 1.2–2.1 server, Offline-Root PKI & ACME v2, Secrets Vault, Transform Engine v2 (FF1/Mask/Tokenize/Blind Index/PII Guard), Encrypted Hash-Chained WAL, Cloud CMK orchestration (AWS KMS / Azure KV), RBAC, OIDC, CMDB/CBOM, Webhooks, SIEM. |
| `pkcs11-cryptkeeper` | Rust (`cdylib`) | PKCS#11 v2.40 shared library (`libckpkcs11.dylib`/`.so`/`.dll`) translating Cryptoki calls to CryptKeeper KMIP over in-process `rustls` mTLS (zero OpenSSL linkage). |
| `kmip-examples` | Go + Python | Go & Python KMIP samples + 12-test independent **PyKMIP OASIS Conformance Suite** (`python/pykmip_conformance.py`). |
| `go-pkcs11-sample` | Go | Go `miekg/pkcs11` client sample exercising `libckpkcs11`. |

### Core Directories in `cryptkeeper`
- `cmd/cryptkeeper/` — Main server binary (HTTPS API `:8000`, KMIP mTLS `:5696`).
- `cmd/cli/` — `cryptkeeper-cli` Cobra CLI.
- `cmd/agent/` — Sidecar/agent binary.
- `internal/kms/` — Unified KMaaS engine (`service.go`, `crypto.go`, `params.go`, `backends/`).
- `internal/kms/backends/` — Pluggable storage & Cloud KMS providers (`postgres`, `memory`, `softhsm`, `aws-kms`, `azure-kms`, `azure-hsm`, `gcp-kms`) + `CloudKeyProvisioner` (`cloud_cmk.go`).
- `internal/kmip/` — Binary TTLV codec (`ttlv.go`) and mTLS KMIP server (`server.go`).
- `internal/pki/` — Offline-root Intermediate CA, certificate issuance, RFC 5280 CRLs, ACME v2.
- `internal/wal/` — Cluster-wide PostgreSQL encrypted hash-chained WAL (`pg_store.go`) + node-local WAL.
- `internal/handlers/` — HTTP REST handlers, RBAC (`RequirePermission`), OIDC, CMDB/CBOM inventory, Webhooks, SIEM.
- `cryptkeeper-ui/` — Vite + React + TypeScript + Tailwind console (Fraunces headings + Murecho body, Microsoft Blue `#0078D4` accent, Dark & Light themes).
- `charts/cryptkeeper/` — Production Helm chart.

---

## 2. Non-Negotiable Rules (Do Not Violate)

### Security & Secrets
1. **Never log, print, or serialize key material, master keys, PINs, client secrets, or plaintext secrets.** Never add `fmt.Println` on key bytes, decrypted secrets, or credentials.
2. **Never commit `.pem`, `.key`, `master.key`, or real cloud credentials.**
3. **Never ship weak defaults in production mode.** `env: production` must refuse to render in Helm and refuse to boot in Go if default `jwtKey` or `postgres.password` are used, or if `replicaCount > 1` lacks a shared `master.key`.
4. **Never use port `8080`.** Server listens on `:8000` (HTTPS) and `:5696` (KMIP mTLS); UI container listens on `:80` (Service `:3000`).

### High Availability (Multi-Replica Kubernetes)
5. **ALWAYS deploy ONLY into the `cryptkeeper` namespace (`-n cryptkeeper`).** NEVER run `helm upgrade` without `-n cryptkeeper` — deploying a second release into `default` creates a competing `cryptkeeper.local` Traefik Ingress that silently hijacks traffic to an empty database.
6. **ALL HA server pods MUST mount the exact same `/app/master.key` Secret.** If pods boot without a shared `master.key` (`existingMasterKeySecret: cryptkeeper-master-key` or `--set-file masterKey=master.key`), each pod generates a different ephemeral key and cross-pod decryption (`DecryptConfig`, KMS keys, Secrets Vault) fails intermittently with `cipher: message authentication failed`.
7. **Never store cluster-wide mutable state only in pod-local RAM.** Every mutable entity (keys, backends, WAL, OIDC states, RBAC, PKI) must live in PostgreSQL. Custom KMS backends are automatically reloaded across pods via `kms.Service.SetBackendSyncHook` on registry misses and `cluster.Event` broadcasts.
8. **PostgreSQL pod labels must match `service/cryptkeeper-postgres` selector** (`app.kubernetes.io/name=cryptkeeper`, `app.kubernetes.io/instance=cryptkeeper`, `app.kubernetes.io/component=postgres`). If `kubectl get endpoints cryptkeeper-postgres -n cryptkeeper` shows `<none>`, new server pods will time out on startup.

### KMIP & PKCS#11 Wire Compatibility
9. **OASIS KMIP TTLV tags in `internal/kmip/ttlv.go` are verified live against PyKMIP.** Do not renumber tags without re-running `kmip-examples/python/pykmip_conformance.py` and `pkcs11-cryptkeeper`'s `cargo test --test live_integration -- --ignored`.
10. **Keep `OpSign`/`OpSignatureVerify`/`OpEncrypt`/`OpDecrypt` backward-compatible:** when `TagCryptographicParameters` is present, honor exact PKCS#11/OASIS parameters (PKCS1v15, PSS, OAEP, raw GCM IV+AAD+tag, CBC-PAD, `TagDigestedData`); when absent, preserve default behavior for PyKMIP and Go/Python samples.
11. **In `pkcs11-cryptkeeper`:** never link OpenSSL (keep pure `rustls`), wrap every exported `C_*` symbol in `catch_unwind`, never hold the global mutex across KMIP network I/O (use per-session `Arc<Mutex<Session>>`), recover poisoned mutexes with `into_inner()`, and keep fork PID detection intact.

### UI & Typography
12. **Preserve the UI design system:** Fraunces (`h1`/`h2`) + Murecho (body/UI), Microsoft Blue (`#0078D4`) primary accent, native 90% density (`html { font-size: 14.4px; }`), permanently dark bottom CLI drawer (`.cli-drawer-dark`), `createPortal` + `.ck-backdrop` for modals/drawers, and Guide sidebar closed by default (`localStorage`). Always test both **Dark** and **Light** themes.

---

## 3. Canonical Commands (Use `Makefile`)

On this workstation, Rancher Desktop binaries live in `~/.rd/bin` (`docker`, `kubectl`, `helm`). Always ensure `PATH="$HOME/.rd/bin:$PATH"` when building Docker images so `docker-credential-osxkeychain` resolves.

```bash
# Run all Go unit tests & vet
make test

# Build & verify React UI
make ui-build

# Build local Docker images (note exact image names!)
#   Server: cryptkeeper-server:local
#   UI:     cryptkeeper-ui:local
make docker-build

# Restart K8s deployments in the cryptkeeper namespace and wait for rollout
make k8s-restart

# Check pods & endpoints in cryptkeeper namespace (verify no duplicate in default!)
make k8s-status

# Forward KMIP port 5696 locally for pkcs11-tool / kmip-examples
make port-forward-kmip

# Validate Helm chart templates (dev + prod guardrails)
make helm-lint
```

### Correct Helm Upgrade Command (Local Dev)
```bash
~/.rd/bin/helm upgrade --install cryptkeeper ./charts/cryptkeeper \
  --namespace cryptkeeper --create-namespace \
  --set env=development \
  --set existingMasterKeySecret=cryptkeeper-master-key
```

---

## 4. Pre-Push Verification Checklist

Before committing and pushing to `main`:
1. `go vet ./... && go test ./...` passes with zero failures.
2. If `cryptkeeper-ui/` changed: `cd cryptkeeper-ui && npm run build` passes cleanly.
3. If `charts/cryptkeeper/` changed: `make helm-lint` passes.
4. If `internal/kmip/` changed: verify against `pkcs11-cryptkeeper` (`cargo test` + live integration test) and PyKMIP conformance.
5. Never commit stray binaries, `.pem`/`.key` files, or `master.key`.

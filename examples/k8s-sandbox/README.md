# CryptKeeper Kubernetes Integration Sandbox

A self-contained Kubernetes sandbox (`namespace: cryptkeeper-demo`) with **three real sample applications** to test CryptKeeper's cloud-native integrations end-to-end without touching the `cryptkeeper` namespace:

| Sample App | Integration Tested | Auth Method | What It Proves |
|---|---|---|---|
| `workload-demo` | **Workload Identity Federation + Bulk Secrets Bundle + Dynamic PostgreSQL Credentials** | Zero static secrets — Kubernetes projected ServiceAccount JWT (`aud: cryptkeeper`) | Pod exchanges its K8s SA JWT at `POST /api/auth/workload/login`, fetches `/api/secrets/bundle?path=/apps/demo`, mints an ephemeral PostgreSQL user on isolated schema `demo_app` via `POST /api/db/roles/demo_readonly/creds`, and exposes a masked JSON status report on `:9090/status`. |
| `agent-sidecar-demo` | **CryptKeeper Sidecar Agent (`cryptkeeper-agent`)** | Zero static secrets — `--workload-rule` + projected SA JWT | Sidecar continuously syncs `/apps/demo` into a RAM-backed `emptyDir` (`medium: Memory`) as `secrets.json`, `secrets.env`, and per-key files; app container reads them with zero CryptKeeper SDK code. |
| `eso-consumer` | **External Secrets Operator (ESO) Bulk Sync** | Least-privilege Machine API Token (`ck_tok_...`) scoped to `/apps/demo` | ESO `SecretStore` calls `GET /api/secrets/bundle?path=/apps/demo` via `dataFrom.extract`, materializes native K8s `Secret/demo-synced-secrets`, and mounts it via `envFrom` into `eso-consumer`. |

---

## Quick Start

```bash
# 1. Authenticate (or export CK_TOKEN / CK_USER + CK_PASS)
export CK_URL="http://cryptkeeper.local"
export CK_USER="admin"
export CK_PASS="<your-admin-password>"

# 2. Bootstrap CryptKeeper resources + deploy all 3 sample apps in -n cryptkeeper-demo
./examples/k8s-sandbox/setup.sh

# 3. Verify all 3 integrations end-to-end
./examples/k8s-sandbox/verify.sh

# 4. Also test local CLI secret injection against the same /apps/demo namespace
./cryptkeeper-cli run --path /apps/demo -- env | grep -E '^(DB_HOST|API_KEY|FEATURE_FLAG)=' | sed 's/=.*/=***REDACTED***/'

# 5. Clean up when done (leaves -n cryptkeeper untouched)
./examples/k8s-sandbox/teardown.sh
```

## Optional: Install External Secrets Operator

If your cluster does not have ESO installed yet, `setup.sh` will still deploy `workload-demo` and `agent-sidecar-demo`. To install ESO:

```bash
helm repo add external-secrets https://charts.external-secrets.io
helm repo update external-secrets
helm upgrade --install external-secrets external-secrets/external-secrets \
  -n external-secrets --create-namespace --set installCRDs=true --wait
```

## Inspecting Live Pods

```bash
# 1. Workload Identity + Dynamic DB JSON report (port 9090, secrets masked)
kubectl exec -n cryptkeeper-demo deploy/workload-demo -- \
  python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9090/status').read().decode())"

# 2. Sidecar Agent logs & synced RAM-volume files
kubectl logs -n cryptkeeper-demo deploy/agent-sidecar-demo -c cryptkeeper-agent --tail=20
kubectl exec -n cryptkeeper-demo deploy/agent-sidecar-demo -c app -- ls -la /var/run/cryptkeeper/secrets

# 3. External Secrets Operator sync status & consumer pod
kubectl get secretstore,externalsecret,secret -n cryptkeeper-demo
kubectl logs -n cryptkeeper-demo deploy/eso-consumer --tail=20
```

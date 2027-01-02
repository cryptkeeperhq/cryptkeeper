#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.rd/bin:$PATH"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

CK_URL="${CK_URL:-http://cryptkeeper.local}"
CK_URL="${CK_URL%/}"
CK_TOKEN="${CK_TOKEN:-}"

if ! command -v kubectl >/dev/null 2>&1; then
  echo "error: kubectl not found in PATH" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required for JSON helpers" >&2
  exit 1
fi

# Resolve an admin bearer token (CK_TOKEN env -> CK_USER/CK_PASS login)
if [[ -z "$CK_TOKEN" ]]; then
  CK_USER="${CK_USER:-admin}"
  if [[ -z "${CK_PASS:-}" ]]; then
    echo "Enter CryptKeeper admin password for '$CK_USER' at $CK_URL (or export CK_TOKEN / CK_PASS):"
    read -r -s CK_PASS
    echo ""
  fi
  LOGIN_BODY=$(U="$CK_USER" P="$CK_PASS" python3 -c 'import json,os; print(json.dumps({"username": os.environ["U"], "password": os.environ["P"]}))')
  LOGIN_RESP=$(curl -fsS -X POST "$CK_URL/api/auth/user" \
    -H "Content-Type: application/json" \
    -d "$LOGIN_BODY")
  CK_TOKEN=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("token",""))' <<<"$LOGIN_RESP")
  if [[ -z "$CK_TOKEN" ]]; then
    echo "error: failed to obtain token from $CK_URL/api/auth/user" >&2
    exit 1
  fi
fi

ck_api() {
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -sS -w "\n%{http_code}" -X "$method" "$CK_URL$path" \
      -H "Authorization: Bearer $CK_TOKEN" \
      -H "Content-Type: application/json" \
      -d "$body"
  else
    curl -sS -w "\n%{http_code}" -X "$method" "$CK_URL$path" \
      -H "Authorization: Bearer $CK_TOKEN"
  fi
}

echo "==> 1/6 Creating Kubernetes namespace & ServiceAccounts (cryptkeeper-demo)"
kubectl apply -f "$SCRIPT_DIR/01-namespace-rbac.yaml"

echo "==> 2/6 Seeding CryptKeeper namespace /apps/demo and sample secrets"
# Create /apps/demo namespace (ignore already-exists)
ck_api POST "/api/paths" '{"path":"/apps/demo","engine_type":"kv","description":"K8s Sandbox Demo Secrets"}' >/dev/null || true

seed_secret() {
  local key="$1" val="$2"
  local payload
  payload=$(python3 -c 'import json,sys; print(json.dumps({"path":"/apps/demo","key":sys.argv[1],"value":sys.argv[2]}))' "$key" "$val")
  local resp code
  resp=$(ck_api POST "/api/secrets" "$payload")
  code=$(echo "$resp" | tail -n1)
  if [[ "$code" -ge 200 && "$code" -lt 300 ]]; then
    echo "    seeded /apps/demo/$key"
  elif [[ "$code" == "409" || "$code" == "400" ]]; then
    echo "    /apps/demo/$key already exists (skipping)"
  else
    echo "    warn: POST /api/secrets ($key) returned HTTP $code"
  fi
}
seed_secret "db_host" "cryptkeeper-postgres.cryptkeeper.svc.cluster.local"
seed_secret "api_key" "demo_sandbox_key_not_for_production"
seed_secret "feature_flag" "pqc_enabled=true"

echo "==> 3/6 Creating Dynamic PostgreSQL role demo_readonly (isolated schema: demo_app)"
DB_ROLE_RESP=$(ck_api POST "/api/db/roles" '{
  "name": "demo_readonly",
  "schema_name": "demo_app",
  "access_mode": "readonly",
  "default_ttl_seconds": 300,
  "max_ttl_seconds": 1800
}')
DB_ROLE_CODE=$(echo "$DB_ROLE_RESP" | tail -n1)
if [[ "$DB_ROLE_CODE" -ge 200 && "$DB_ROLE_CODE" -lt 300 ]]; then
  echo "    created dynamic DB role demo_readonly (schema=demo_app)"
else
  echo "    dynamic DB role demo_readonly already exists or skipped (HTTP $DB_ROLE_CODE)"
fi

echo "==> 4/6 Registering Kubernetes OIDC Workload Trust Rules (using live cluster JWKS)"
OIDC_ISSUER=$(kubectl get --raw /.well-known/openid-configuration | python3 -c 'import json,sys; print(json.load(sys.stdin)["issuer"])')
CLUSTER_JWKS=$(kubectl get --raw /openid/v1/jwks)

register_rule() {
  local rule_name="$1" subject="$2" res_type="$3" patterns_json="$4" actions_json="$5"
  # Delete existing rule with same name so JWKS stays fresh across cluster restarts
  local existing_id
  existing_id=$(ck_api GET "/api/access/workload-rules" | sed '$d' | python3 -c '
import json,sys
rules = json.loads(sys.stdin.read() or "[]")
for r in rules:
    if r.get("name") == sys.argv[1]:
        print(r.get("id",""))
        break
' "$rule_name" 2>/dev/null || true)
  if [[ -n "$existing_id" ]]; then
    ck_api DELETE "/api/access/workload-rules/$existing_id" >/dev/null || true
  fi

  local payload
  payload=$(python3 -c '
import json, sys
print(json.dumps({
    "name": sys.argv[1],
    "issuer": sys.argv[2],
    "static_jwks_json": sys.argv[3],
    "audience": "cryptkeeper",
    "subject_pattern": sys.argv[4],
    "role": "secrets-editor",
    "resource_type": sys.argv[5],
    "resource_patterns": json.loads(sys.argv[6]),
    "actions": json.loads(sys.argv[7]),
    "token_ttl_minutes": 15
}))
' "$rule_name" "$OIDC_ISSUER" "$CLUSTER_JWKS" "$subject" "$res_type" "$patterns_json" "$actions_json")

  local resp code
  resp=$(ck_api POST "/api/access/workload-rules" "$payload")
  code=$(echo "$resp" | tail -n1)
  if [[ "$code" -ge 200 && "$code" -lt 300 ]]; then
    echo "    registered workload rule $rule_name -> $subject"
  else
    echo "error: failed to register workload rule $rule_name (HTTP $code): $(echo "$resp" | sed '$d')" >&2
    exit 1
  fi
}

register_rule "k8s-demo-workload" \
  "system:serviceaccount:cryptkeeper-demo:demo-workload" \
  "*" \
  '["/apps/demo","/apps/demo/*","demo_readonly"]' \
  '["read"]'

register_rule "k8s-demo-agent" \
  "system:serviceaccount:cryptkeeper-demo:demo-agent" \
  "secret" \
  '["/apps/demo","/apps/demo/*"]' \
  '["read","list"]'

echo "==> 5/6 Deploying Workload Identity + Sidecar Agent sample apps"
kubectl apply -f "$SCRIPT_DIR/02-workload-identity-app.yaml"
kubectl apply -f "$SCRIPT_DIR/03-agent-sidecar-app.yaml"

echo "==> 6/6 Configuring External Secrets Operator (ESO) sample app"
if kubectl get crd externalsecrets.external-secrets.io >/dev/null 2>&1; then
  TOK_NAME="eso-demo-reader-$(date +%s)"
  TOK_RESP=$(ck_api POST "/api/access/tokens" "{
    \"name\": \"$TOK_NAME\",
    \"role\": \"secrets-editor\",
    \"resource_type\": \"secret\",
    \"resource_patterns\": [\"/apps/demo\", \"/apps/demo/*\"],
    \"actions\": [\"read\"],
    \"ttl_days\": 7
  }")
  TOK_CODE=$(echo "$TOK_RESP" | tail -n1)
  if [[ "$TOK_CODE" -lt 200 || "$TOK_CODE" -ge 300 ]]; then
    echo "error: failed to mint ESO token (HTTP $TOK_CODE): $(echo "$TOK_RESP" | sed '$d')" >&2
    exit 1
  fi
  ESO_TOKEN=$(echo "$TOK_RESP" | sed '$d' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("secret") or d.get("token",""))')
  kubectl create secret generic cryptkeeper-eso-token \
    -n cryptkeeper-demo \
    --from-literal=token="$ESO_TOKEN" \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl label secret cryptkeeper-eso-token \
    -n cryptkeeper-demo \
    external-secrets.io/type=webhook --overwrite
  kubectl apply -f "$SCRIPT_DIR/04-eso-demo.yaml"
else
  echo "    ESO CRDs not installed — skipping 04-eso-demo.yaml (see README.md to install ESO)"
fi

echo ""
echo "Sandbox deployed in namespace 'cryptkeeper-demo'. Run ./examples/k8s-sandbox/verify.sh to test all apps."

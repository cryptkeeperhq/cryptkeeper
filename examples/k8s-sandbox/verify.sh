#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.rd/bin:$PATH"
NS="cryptkeeper-demo"

echo "==> Waiting for sample deployments in -n $NS..."
kubectl rollout status deployment/workload-demo -n "$NS" --timeout=90s
kubectl rollout status deployment/agent-sidecar-demo -n "$NS" --timeout=90s

echo ""
echo "=== [1/3] Workload Identity + Bulk Secrets Bundle + Dynamic DB ==="
kubectl exec -n "$NS" deploy/workload-demo -- \
  python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9090/status').read().decode())"

echo ""
echo "=== [2/3] CryptKeeper Sidecar Agent (RAM-backed emptyDir) ==="
echo "Files in /var/run/cryptkeeper/secrets:"
kubectl exec -n "$NS" deploy/agent-sidecar-demo -c app -- ls -la /var/run/cryptkeeper/secrets
echo "Synced env key names (values redacted):"
kubectl exec -n "$NS" deploy/agent-sidecar-demo -c app -- \
  sh -c "cut -d= -f1 /var/run/cryptkeeper/secrets/secrets.env"

if kubectl get externalsecret demo-app-secrets -n "$NS" >/dev/null 2>&1; then
  echo ""
  echo "=== [3/3] External Secrets Operator (dataFrom.extract -> /api/secrets/bundle) ==="
  kubectl rollout status deployment/eso-consumer -n "$NS" --timeout=90s
  kubectl get secretstore,externalsecret -n "$NS"
  echo "Keys materialized in Secret/demo-synced-secrets:"
  kubectl get secret demo-synced-secrets -n "$NS" -o jsonpath='{.data}' | \
    python3 -c 'import json,sys; print(sorted(json.loads(sys.stdin.read()).keys()))'
  echo "Consumer pod log:"
  kubectl logs -n "$NS" deploy/eso-consumer --tail=5
else
  echo ""
  echo "=== [3/3] ESO demo not deployed (install External Secrets Operator to enable) ==="
fi

echo ""
echo "All active sandbox checks PASSED."

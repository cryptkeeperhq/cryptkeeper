#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.rd/bin:$PATH"

echo "==> Deleting namespace cryptkeeper-demo (leaving -n cryptkeeper untouched)..."
kubectl delete namespace cryptkeeper-demo --ignore-not-found=true --wait=true
echo "Done."

# Kubernetes External Secrets Operator (ESO) Integration

Use [External Secrets Operator](https://external-secrets.io/) to sync secrets from **CryptKeeper** into native Kubernetes `Secret` objects — zero custom sidecars or application SDK changes required.

## 1. Create a Least-Privilege Service Token in CryptKeeper
1. Open CryptKeeper → **Access & RBAC → API Tokens → New Scoped API Token**.
2. Set:
   - **Role:** `secrets-editor` (or custom read-only)
   - **Resource Type:** `secret`
   - **Resource Patterns:** `/projects/app`
   - **Actions:** `read`
3. Copy the generated `ck_...` token.

## 2. Apply the `SecretStore` and `ExternalSecret`
```bash
# Edit secretstore-cryptkeeper.yaml with your ck_... token (or create the Secret via kubectl)
kubectl create secret generic cryptkeeper-eso-token \
  --from-literal=token="ck_..." -n default

kubectl apply -f secretstore-cryptkeeper.yaml
kubectl apply -f externalsecret-example.yaml

# Verify synchronization
kubectl get externalsecret app-db-credentials -n default
kubectl get secret app-db-credentials -n default -o jsonpath='{.data.DB_PASSWORD}' | base64 -d
```

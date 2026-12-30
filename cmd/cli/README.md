# `cryptkeeper-cli`

First-class CLI for **CryptKeeper** — Post-Quantum & Classical KMS, Offline-Root PKI, Secrets Vault, Transform Engine v2, Encrypted Hash-Chained WAL, and CMDB/CBOM Inventory.

## Build

```bash
go build -o cryptkeeper-cli ./cmd/cli
```

## Authentication

Credentials are stored per-profile in `~/.cryptkeeper/credentials.json` (`0600`). Never commit tokens into a working directory config file.

```bash
# Browser sign-in (default — works with OIDC/SSO & local accounts)
./cryptkeeper-cli auth login --url http://cryptkeeper.local

# Headless username/password sign-in (prompts for hidden password)
./cryptkeeper-cli auth login --url http://cryptkeeper.local -u admin

# Sign in with a machine Service Token (validated against server)
./cryptkeeper-cli auth login --url http://cryptkeeper.local --token ck_...

# Sign in with AppRole (automation)
./cryptkeeper-cli auth login --url https://ck.corp.internal --role-id <id> --secret-id <secret>

# Named profiles (--profile prod / --profile staging)
./cryptkeeper-cli auth login --profile prod --url https://ck.corp.internal

# Check active session / list profiles / log out
./cryptkeeper-cli auth status
./cryptkeeper-cli auth profiles
./cryptkeeper-cli auth logout
```

For CI/CD pipelines, environment variables override saved profiles:
`CRYPTKEEPER_URL`, `CRYPTKEEPER_TOKEN`, `CRYPTKEEPER_PROFILE`, `CRYPTKEEPER_CACERT`, `CRYPTKEEPER_INSECURE`.

## Global Flags

- `--url <url>` — Server URL override
- `--token <token>` — Bearer JWT or Service Token override
- `--profile <name>` — Select named profile
- `-o, --output <table|json>` — Aligned human tables (default) or pure JSON for `jq` piping
- `--cacert <path>` — PEM CA bundle for server TLS verification
- `--insecure` — Skip TLS verification (local dev only)

## Common Commands

```bash
# KMS & Post-Quantum Keys
./cryptkeeper-cli kms list
./cryptkeeper-cli kms create --name payments-pqc --alg ML-KEM-768
./cryptkeeper-cli kms encrypt payments-pqc "hello world"
./cryptkeeper-cli kms rotate payments-pqc
./cryptkeeper-cli kms backends

# Secrets Vault (alias: kv)
./cryptkeeper-cli secrets paths
./cryptkeeper-cli secrets mkns /projects/app
./cryptkeeper-cli secrets put /projects/app db_pass "s3cr3t"
./cryptkeeper-cli secrets get /projects/app db_pass --raw

# PKI & Intermediate CAs
./cryptkeeper-cli pki intermediates list
./cryptkeeper-cli pki intermediates disable <subca-id>
./cryptkeeper-cli pki intermediates delete <subca-id>
./cryptkeeper-cli pki certs list
./cryptkeeper-cli pki certs issue --subca <id> --cn my-client --profile kmip-client --out-dir ./certs

# Encrypted WAL, Cluster & Inventory
./cryptkeeper-cli wal status
./cryptkeeper-cli wal verify
./cryptkeeper-cli wal export --format ocsf
./cryptkeeper-cli inventory cbom -o json
./cryptkeeper-cli cluster status
./cryptkeeper-cli kmip status
```

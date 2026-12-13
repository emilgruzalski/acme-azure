# acme-az-aca

[![CI](https://github.com/emilgruzalski/acme-az-aca/actions/workflows/ci.yml/badge.svg)](https://github.com/emilgruzalski/acme-az-aca/actions/workflows/ci.yml)
[![Security scan](https://github.com/emilgruzalski/acme-az-aca/actions/workflows/scan.yml/badge.svg)](https://github.com/emilgruzalski/acme-az-aca/actions/workflows/scan.yml)
[![Release](https://img.shields.io/github/v/release/emilgruzalski/acme-az-aca)](https://github.com/emilgruzalski/acme-az-aca/releases/latest)
[![License](https://img.shields.io/github/license/emilgruzalski/acme-az-aca)](LICENSE)

A sidecar container that keeps **Let's Encrypt certificates for Azure Container Apps** issued and renewed: it answers the ACME HTTP-01 challenges, converts the certificate to PFX in memory and imports it into **Azure Key Vault**, where your Container Apps custom domains pick it up.

Use it to serve your own domains on Container Apps with free, automatically renewed certificates — without a cron job, a VM or certificates copied around by hand.

- **Hands-off renewal** — checks Key Vault every 24 hours and renews 30 days before expiry, as soon as `DOMAINS` changes (added or removed) or when `ACME_CA_URL` points at another CA; failed cycles retry with exponential backoff from one hour, and the outcome of the last one is reported at `/status`.
- **Key Vault native** — PEM → PFX conversion in memory (RSA and ECDSA, no OpenSSL), imported straight into Key Vault; the ACME account key is kept there too, so restarts reuse the same Let's Encrypt account.
- **Locked down** — distroless `nonroot` multi-arch image, managed identity authentication, cosign-signed releases with SBOM and provenance attestations.

## Requirements

- An Azure Key Vault and a managed identity (or service principal) with **Key Vault Certificates Officer** on it — plus **Key Vault Secrets Officer** for ACME account persistence (recommended; without it a new Let's Encrypt account is registered on every restart).
- Port 80 publicly reachable from the internet, so Let's Encrypt can reach the ingress for HTTP-01. The ingress forwards it to the container's port 8080.
- DNS for every domain in `DOMAINS` pointing to the Container Apps environment's load balancer.
- Exactly **one replica** — HTTP-01 challenge tokens are held in memory, so a second replica would answer challenges with 404.

## Quick start

### Deploy to Azure Container Apps

```bash
az containerapp create \
  --name acme-az-aca \
  --resource-group mygroup \
  --environment myenv \
  --image ghcr.io/emilgruzalski/acme-az-aca:latest \
  --target-port 8080 \
  --ingress external \
  --min-replicas 1 \
  --max-replicas 1 \
  --env-vars \
    DOMAINS="dev.example.com,prd.example.com" \
    AZURE_KEYVAULT_NAME="<keyvault-name>"
```

> [!IMPORTANT]
> Set up the ingress rule routing `/.well-known/acme-challenge/*` to this container **before** the first certificate run. Without it the HTTP-01 challenge times out and you burn Let's Encrypt rate limits (5 failed validations per domain per hour, 5 duplicate certificates per week). Try it against the [staging CA](#test-against-the-lets-encrypt-staging-ca) first.

Release images are published to `ghcr.io/emilgruzalski/acme-az-aca` on every version tag, as a multi-arch manifest for `linux/amd64` and `linux/arm64`, tagged `MAJOR.MINOR.PATCH`, `MAJOR.MINOR` and `latest`.

## Configuration

### Required

| Variable | Description |
| --- | --- |
| `DOMAINS` | Comma-separated domain list (e.g. `dev.example.com,prd.example.com`); spaces, case and duplicates are ignored |
| `AZURE_KEYVAULT_NAME` | Azure Key Vault name, for a vault in the public cloud (`https://<name>.vault.azure.net/`) — or set `AZURE_KEYVAULT_URL` instead |

### Optional

| Variable | Default | Description |
| --- | --- | --- |
| `AZURE_KEYVAULT_URL` | — | Full Key Vault URL, for sovereign clouds (e.g. `https://<name>.vault.azure.cn/`); takes precedence over `AZURE_KEYVAULT_NAME` |
| `EMAIL` | — | Contact email for the ACME account; also the default sender and recipient of notifications |
| `AZURE_CERT_NAME` | `acme-cert` | Certificate name in Key Vault |
| `ACME_ACCOUNT_SECRET_NAME` | `acme-account-key` | Key Vault secret holding the ACME account key; set empty to disable persistence |
| `CHECK_INTERVAL` | `24h` | Renewal check interval (Go duration format), randomized by ±10% |
| `RETRY_INTERVAL` | `1h` | First retry delay after a failed cycle, doubled after every further failure up to `CHECK_INTERVAL`, randomized by ±10% |
| `RENEW_BEFORE_DAYS` | `30` | Days before expiry to trigger renewal |
| `ACME_CA_URL` | Let's Encrypt production directory | ACME directory URL — point at the Let's Encrypt staging endpoint when testing |
| `PFX_PASSWORD` | *(empty)* | PFX password |
| `HTTP_ADDR` | `:8080` | Listen address for HTTP-01 challenges — the ingress target port |
| `ADMIN_ADDR` | `:8081` | Listen address for `/healthz` and `/status`; keep it off the ingress |
| `NOTIFY_EMAIL_ENABLED` | `false` | Enable SMTP error notifications |
| `SMTP_HOST` | — | SMTP server hostname |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USERNAME` | — | SMTP username |
| `SMTP_PASSWORD` | — | SMTP password |
| `SMTP_FROM` | `$EMAIL` | Notification sender address |
| `SMTP_TO` | `$EMAIL` | Notification recipient address |

### Authentication

Uses [`DefaultAzureCredential`](https://pkg.go.dev/github.com/Azure/azure-sdk-for-go/sdk/azidentity#NewDefaultAzureCredential). In Container Apps, assign a managed identity with Key Vault Certificates Officer (plus Key Vault Secrets Officer for ACME account persistence) — no credentials in environment variables needed. For local runs or CI, fall back to a service principal via `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET`.

### Endpoints

| Port | Path | Description |
| --- | --- | --- |
| 8080 (`HTTP_ADDR`) | `/.well-known/acme-challenge/*` | HTTP-01 challenge responses for Let's Encrypt; nothing else is served here |
| 8081 (`ADMIN_ADDR`) | `/healthz` | Liveness probe — always `200` while the process runs |
| 8081 (`ADMIN_ADDR`) | `/status` | Outcome of the last renewal cycle as JSON (`healthy`, `last_check`, `last_success`, `last_error`) |

`/status` carries raw error messages (vault names, CA responses), so it sits on a port the ingress does not expose. Point the Container Apps liveness probe at `8081` `/healthz`.

## Recipes

### Test against the Let's Encrypt staging CA

Point `ACME_CA_URL` at the staging directory until the ingress rule and DNS are proven. Staging certificates are not trusted by browsers, but the flow is identical and its rate limits are far higher:

```bash
ACME_CA_URL=https://acme-staging-v02.api.letsencrypt.org/directory
```

To switch to production, remove the variable. Every certificate is tagged in Key Vault with the directory it came from (`acme-ca`), so the next cycle sees the staging certificate and replaces it. Certificates imported before 2.0.0 have no tag: delete the staging one or set a new `AZURE_CERT_NAME`.

### Get an email when a cycle fails

```bash
NOTIFY_EMAIL_ENABLED=true
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-password   # App Password, not your account password
```

Notifications go to `SMTP_TO` (default: `EMAIL`) from `SMTP_FROM` (default: `EMAIL`). One message goes out when renewal starts failing, a reminder at most once a day while it keeps failing, and one when it recovers — retries in between send nothing. Port `465` uses implicit TLS; any other port upgrades with STARTTLS when the server offers it. The app refuses to start when notifications are on but the SMTP settings are incomplete. Store `SMTP_PASSWORD` as a Container Apps secret, not a plain environment variable.

### Run locally

```bash
docker run -d \
  -p 80:8080 -p 8081:8081 \
  -e DOMAINS="dev.example.com,prd.example.com" \
  -e AZURE_TENANT_ID="<tenant-id>" \
  -e AZURE_CLIENT_ID="<client-id>" \
  -e AZURE_CLIENT_SECRET="<client-secret>" \
  -e AZURE_KEYVAULT_NAME="<keyvault-name>" \
  ghcr.io/emilgruzalski/acme-az-aca:latest
```

Port 80 must be publicly reachable for the ACME challenge — running locally without a tunnel won't get you a certificate, but is fine for testing startup and `http://localhost:8081/healthz`.

### Build the image from source

```bash
docker build -t acme-az-aca .
```

## How it works

Runs as a long-lived sidecar alongside your app containers. An ingress rule routes `/.well-known/acme-challenge/*` to this container; everything else hits your apps normally.

```text
                  ┌─ Azure Container Apps Environment ──────────────┐
                  │                                                 │
                  │   UI app (dev.example.com)                      │
  Internet ─► LB ─┼─► UI app (prd.example.com)                      │
                  │   acme-az-aca   :8080 challenges, :8081 status  │
                  │        │                                        │
                  │        │ PFX import                             │
                  │        ▼                                        │
                  │   Azure Key Vault ◄─── cert binding (ACA reads) │
                  └─────────────────────────────────────────────────┘

  Routing inside the environment:
    /.well-known/acme-challenge/*   →   acme-az-aca
    everything else                 →   UI apps
```

On each cycle (default: 24h):

1. Check the certificate in Key Vault — renew when it is missing, came from another ACME directory, its names differ from `DOMAINS` (one added or removed), or it expires within the threshold (default: 30 days); otherwise skip and sleep. The log line `certificate renewal needed` says which. A transient Key Vault error aborts the cycle instead of triggering a needless reissue.
2. Request a new certificate from Let's Encrypt via ACME HTTP-01.
3. Let's Encrypt calls `http://<domain>/.well-known/acme-challenge/<token>` — the ingress routes it here, and the container responds with the token.
4. Convert PEM → PFX in memory (no OpenSSL, handles RSA and ECDSA).
5. Import the PFX into Key Vault, tagged `acme-ca=<directory URL>`. Container Apps picks it up for custom domain bindings.

If any step fails, an error notification goes out (when SMTP is configured) and the cycle retries after `RETRY_INTERVAL` (default: 1h), then 2h, 4h and so on up to the check interval, so a broken ingress or DNS record costs a few failed validations a day rather than one an hour. Nothing is contacted at startup: the ACME account key is read from Key Vault, the CA's directory fetched and the account registered by the first cycle that needs them, so a Key Vault or CA outage when the container starts is retried the same way instead of crash-looping. All waits are randomized by ±10% (a 24h interval lands anywhere between 21.6h and 26.4h), so instances started together, such as several apps rolled out by one pipeline, drift apart instead of contacting Let's Encrypt at the same moment every day. The outcome of the last cycle is exposed as JSON at `/status`.

The ACME account key is persisted as a Key Vault secret (default name: `acme-account-key`), so restarts reuse the same Let's Encrypt account instead of registering a new one each time — Let's Encrypt rate-limits new registrations per IP.

## Troubleshooting

**HTTP-01 challenge fails**
Let's Encrypt couldn't reach port 80. Check that the `/.well-known/acme-challenge/*` ingress rule is in place, DNS for all domains resolves to the load balancer, and nothing is blocking inbound port 80.

**Key Vault access denied**
The identity (managed or service principal) is missing the `Key Vault Certificates Officer` role assignment on the vault. If the vault is still on the legacy access policy model, the equivalent permissions are `get` and `import` on certificates. A warning about the ACME account key means the identity additionally lacks `Key Vault Secrets Officer` (`get`/`set` on secrets) — renewal still works, but each restart registers a new Let's Encrypt account. Only a permission error (403) falls back like this; any other failure reading the key fails the cycle and is retried, so an outage never switches accounts behind your back.

**Is it healthy right now?**
`GET :8081/status` (from inside the environment, or with `docker run -p 8081:8081` locally) returns the outcome of the last renewal cycle as JSON (`healthy`, `last_check`, `last_success`, `last_error`). `/healthz` is a pure liveness probe and always returns 200 while the process runs.

**Certificate not updating in Container Apps**
The import itself usually succeeds — a `certificate renewed` line in the container logs confirms it, while a failed import logs `certificate cycle failed` with `uploading to key vault: …`. The Container Apps custom domain binding can take a few minutes to refresh after the import.

**Hitting Let's Encrypt rate limits**
5 failed validations per domain per hour, 5 duplicate certificates per week. Test against the [staging CA](#test-against-the-lets-encrypt-staging-ca) first.

Still stuck? See [Support](#support).

## Security

- Runs as `nonroot` in a distroless image — no shell, no package manager.
- Prefer a managed identity over service principal credentials.
- Pass secrets via Container Apps secrets or Key Vault references, not plain environment variables.
- Only `/.well-known/acme-challenge/*` is served on the ingress port; health and status details stay on the internal admin port.
- Port 80 only needs to be reachable while Let's Encrypt is actively verifying challenges.
- Release images carry SBOM and provenance attestations and are signed with [cosign](https://github.com/sigstore/cosign) (keyless, GitHub OIDC):

```bash
cosign verify ghcr.io/emilgruzalski/acme-az-aca:latest \
  --certificate-identity-regexp '^https://github\.com/emilgruzalski/acme-az-aca/\.github/workflows/ci\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The identity pins the signer to the release job: `ci.yml` running on a `v*` version tag. A signature made by any other workflow or from a branch is rejected. To verify one specific release, pass its exact identity instead:

```bash
cosign verify ghcr.io/emilgruzalski/acme-az-aca:1.2.6 \
  --certificate-identity https://github.com/emilgruzalski/acme-az-aca/.github/workflows/ci.yml@refs/tags/v1.2.6 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To report a vulnerability, follow [SECURITY.md](SECURITY.md) — please do not open a public issue.

## Support

- **Questions and bugs** — [GitHub Issues](https://github.com/emilgruzalski/acme-az-aca/issues); see [SUPPORT.md](SUPPORT.md) for what to include.
- **Changes between versions** — [CHANGELOG.md](CHANGELOG.md).
- **Contributing** — contributions are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the end-to-end test and the pull request process. This project follows a [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).

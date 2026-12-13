# acme-azure

[![CI](https://github.com/emilgruzalski/acme-azure/actions/workflows/ci.yml/badge.svg)](https://github.com/emilgruzalski/acme-azure/actions/workflows/ci.yml)
[![Security scan](https://github.com/emilgruzalski/acme-azure/actions/workflows/scan.yml/badge.svg)](https://github.com/emilgruzalski/acme-azure/actions/workflows/scan.yml)
[![Release](https://img.shields.io/github/v/release/emilgruzalski/acme-azure)](https://github.com/emilgruzalski/acme-azure/releases/latest)
[![License](https://img.shields.io/github/license/emilgruzalski/acme-azure)](LICENSE)

A small container that keeps **Let's Encrypt certificates for Azure Container Apps** issued and renewed: it proves control of your domains over DNS-01 or HTTP-01, converts the certificate to PFX in memory and imports it into **Azure Key Vault**, where your Container Apps custom domains pick it up. It runs in your environment next to your apps, as a scheduled job or as a container app of its own.

Use it to serve your own domains on Container Apps with free, automatically renewed certificates — without a cron job, a VM or certificates copied around by hand.

**When to use it instead of the [managed certificates](https://learn.microsoft.com/azure/container-apps/custom-domains-managed-certificates) built into Container Apps:** those are free and need nothing running, so prefer them when they fit. Reach for acme-azure when you need what they don't do — **wildcard certificates**, **internal (VNet-only) environments** that Let's Encrypt cannot reach over HTTP, or a certificate in **Key Vault** you can also bind to Application Gateway, Front Door or anything else. Those cases use DNS-01 against Azure DNS and run as a **scheduled Container Apps job**: no ingress, no open port, nothing running between renewals.

- **Hands-off renewal** — checks Key Vault every 24 hours and renews in the last third of the certificate's lifetime (30 days before expiry for a 90-day certificate), earlier when the CA asks for it through [ARI](https://www.rfc-editor.org/rfc/rfc9773.html), as soon as `DOMAINS` changes (added or removed) or when `ACME_CA_URL` points at another CA; failed cycles retry with exponential backoff from one hour, and the outcome of the last one is reported at `/status`.
- **Key Vault native** — PEM → PFX conversion in memory (RSA and ECDSA, no OpenSSL), imported straight into Key Vault; the ACME account key is kept there too, so restarts reuse the same Let's Encrypt account.
- **Two challenge types** — HTTP-01 served by a long-running container, or DNS-01 through Azure DNS (or any DNS behind a webhook) for wildcard and internal-only domains, as a long-running container or a single run per schedule (`RUN_ONCE`).
- **Locked down** — distroless `nonroot` multi-arch image, managed identity authentication, cosign-signed releases with SBOM and provenance attestations.

## Requirements

- An Azure Key Vault and a managed identity (or service principal) with **Key Vault Certificates Officer** on it — plus **Key Vault Secrets Officer** for ACME account persistence (recommended; without it a new Let's Encrypt account is registered on every restart). Both roles cover the whole vault, so give this tool a vault of its own: see [Least privilege](#least-privilege).

For **HTTP-01** (default):

- Port 80 publicly reachable from the internet, so Let's Encrypt can reach the ingress. The ingress forwards it to the container's port 8080.
- DNS for every domain in `DOMAINS` pointing to the Container Apps environment's load balancer.
- Exactly **one replica** — HTTP-01 challenge tokens are held in memory, so a second replica would answer challenges with 404.
- No wildcard domains: Let's Encrypt only issues those over DNS-01.

For **DNS-01** (`CHALLENGE=dns-01`):

- The domains' zone hosted in **Azure DNS**, and **DNS Zone Contributor** on that zone for the same identity (or on a small zone used only for challenges: see [Least privilege](#least-privilege)). For DNS hosted elsewhere, a webhook that creates and deletes TXT records (`DNS_PROVIDER=httpreq`).
- Nothing else: no ingress, no public endpoint, any number of replicas or a scheduled job.

## Quick start

Both setups start the same way: a user-assigned identity with the Key Vault roles. Creating it before the container means the first run already has access.

```bash
az identity create --name id-acme-azure --resource-group mygroup
principal=$(az identity show --name id-acme-azure --resource-group mygroup --query principalId -o tsv)
vault=$(az keyvault show --name "<keyvault-name>" --query id -o tsv)
for role in "Key Vault Certificates Officer" "Key Vault Secrets Officer"; do
  az role assignment create --assignee-object-id "$principal" --assignee-principal-type ServicePrincipal \
    --role "$role" --scope "$vault"
done
```

Then pick one:

| | DNS-01 as a scheduled job | HTTP-01 as a container app |
| --- | --- | --- |
| Use it when | the zone is in Azure DNS; wildcards; internal-only environments | the zone is elsewhere and the domains are served publicly by this environment |
| Needs | **DNS Zone Contributor** on the zone | an HTTP route configuration on the environment, exactly one replica |
| Runs | once a day, nothing in between | all the time |
| Steps | [Wildcard certificate as a scheduled job](#wildcard-certificate-as-a-scheduled-job-dns-01): one more role and one command | below |

The same two setups as templates, with the identity and role assignments included: [`examples/`](examples/README.md) (Bicep and Terraform).

### HTTP-01 as a container app

Container Apps has no per-app path rules, so sending only `/.well-known/acme-challenge/*` to this container takes an [HTTP route configuration](https://learn.microsoft.com/azure/container-apps/rule-based-routing) on the environment. The custom domains are then bound to the route configuration, [not to your app](https://learn.microsoft.com/azure/container-apps/rule-based-routing-custom-domain).

1. Point each domain's DNS at the environment (an `A` record and the `asuid` `TXT` record, as in the page linked above).

2. Create the container. Its ingress stays internal: the route configuration is what makes it reachable.

   ```bash
   az containerapp create \
     --name acme-azure \
     --resource-group mygroup \
     --environment myenv \
     --image ghcr.io/emilgruzalski/acme-azure:2.0 \
     --target-port 8080 \
     --ingress internal \
     --allow-insecure \
     --min-replicas 1 \
     --max-replicas 1 \
     --user-assigned <identity-resource-id> \
     --env-vars \
       DOMAINS="dev.example.com,prd.example.com" \
       AZURE_KEYVAULT_NAME="<keyvault-name>" \
       AZURE_CLIENT_ID="<identity-client-id>" \
       ACME_CA_URL="https://acme-staging-v02.api.letsencrypt.org/directory"
   ```

3. Route the challenge path to it and everything else to your app. Save this as `routing.yml`:

   ```yaml
   customDomains:
     - name: dev.example.com
       bindingType: Disabled # HTTP only, until the certificate exists
     - name: prd.example.com
       bindingType: Disabled
   rules:
     - description: ACME HTTP-01 challenges
       routes:
         - match:
             pathSeparatedPrefix: /.well-known/acme-challenge
       targets:
         - containerApp: acme-azure
     - description: Everything else
       routes:
         - match:
             prefix: /
       targets:
         - containerApp: myapp
   ```

   ```bash
   az containerapp env http-route-config create \
     --resource-group mygroup \
     --name myenv \
     --http-route-config-name acmeroutes \
     --yaml routing.yml
   ```

4. The container's first attempt ran before the route existed and failed; it retries after an hour, or at once if you restart its revision (`az containerapp revision restart`). Check its log for `certificate renewed`. It runs against the [staging CA](#test-against-the-lets-encrypt-staging-ca) here on purpose: a route that does not work yet costs failed validations, and Let's Encrypt allows only 5 per domain per hour in production. When staging works, remove `ACME_CA_URL`.

5. [Bind the certificate](#bind-the-certificate-in-container-apps).

### Bind the certificate in Container Apps

Once the first certificate is in Key Vault, add it to the Container Apps environment as a Key Vault reference — once; renewals are picked up from Key Vault from then on. The environment reads it with its own identity, which needs **Key Vault Secrets User** on the vault:

```bash
az containerapp env identity assign --name myenv --resource-group mygroup --system-assigned
az containerapp env certificate upload \
  --name myenv \
  --resource-group mygroup \
  --certificate-name acme-cert \
  --akv-url "https://<keyvault-name>.vault.azure.net/secrets/acme-cert" \
  --identity system
az containerapp hostname bind --name myapp --resource-group mygroup \
  --hostname dev.example.com --environment myenv --certificate acme-cert
```

With HTTP-01 the domains belong to the route configuration, so skip `hostname bind`: in `routing.yml` set `bindingType: SniEnabled` and `certificateId` (the `id` in the output of `certificate upload`) on each domain, then run `az containerapp env http-route-config update` with the same arguments as `create`.

The `--akv-url` is the versionless secret URL of the certificate (Key Vault exposes every certificate as a secret of the same name), so each renewal is picked up without touching the binding. Container Apps applies a rotated certificate [within 12 hours](https://learn.microsoft.com/azure/container-apps/key-vault-certificates-manage#rotate-certificates), well inside the 30-day renewal window.

Release images are published to `ghcr.io/emilgruzalski/acme-azure` on every version tag, as a multi-arch manifest for `linux/amd64` and `linux/arm64`, tagged `MAJOR.MINOR.PATCH`, `MAJOR.MINOR` and `latest`. Pin `MAJOR.MINOR`, as the examples here do: a new major version can change ports or settings.

Up to 1.3.2 the project and its image were called `acme-az-aca`. Those images stay at `ghcr.io/emilgruzalski/acme-az-aca` and are no longer updated (to verify one with cosign, use `acme-az-aca` in both the image name and the identity); 2.0.0 and later are published only under the new name.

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
| `RENEW_BEFORE_DAYS` | a third of the lifetime | Days before expiry to trigger renewal. Left unset, it follows the certificate (30 days for a 90-day certificate, 15 for a 45-day one, 2 for a 6-day one) and waits for the CA's ARI window; set, it renews on that day regardless of the window |
| `ARI_ENABLED` | `true` | Ask the CA for its suggested renewal window ([ACME Renewal Information](https://www.rfc-editor.org/rfc/rfc9773.html)) and renew when it falls due, even if expiry is far off |
| `KEY_TYPE` | `rsa2048` | Certificate key: `rsa2048`, `rsa3072`, `rsa4096`, `ec256` or `ec384`. Container Apps [does not accept P-384](https://learn.microsoft.com/azure/container-apps/key-vault-certificates-manage#exceptions), so use `ec384` only for other consumers of the Key Vault certificate |
| `ACME_PROFILE` | — | [ACME profile](https://letsencrypt.org/docs/profiles/) to request, e.g. `tlsserver` or `shortlived` at Let's Encrypt; unset leaves the choice to the CA |
| `ACME_CA_URL` | Let's Encrypt production directory | ACME directory URL — point at the Let's Encrypt staging endpoint when testing |
| `PFX_PASSWORD` | *(empty)* | PFX password |
| `CHALLENGE` | `http-01` | `http-01`, or `dns-01` for wildcard and internal-only domains |
| `DNS_PROVIDER` | `azure` | DNS-01 only: `azure` (Azure DNS, see below) or `httpreq` (a webhook, configured by lego's [`HTTPREQ_*` variables](https://go-acme.github.io/lego/dns/httpreq/)) |
| `DNS_RESOLVERS` | system resolvers | DNS-01 only: comma-separated resolvers (`host` or `host:port`) for the propagation check, e.g. when the system resolver sees a split-horizon view |
| `DNS_PROPAGATION_WAIT` | — | DNS-01 only: skip the propagation check and wait this long instead (Go duration) |
| `RUN_ONCE` | `false` | Run a single cycle and exit — `0` when the certificate is valid or was renewed, `1` when the cycle failed. For scheduled Container Apps jobs |
| `HTTP_ADDR` | `:8080` | Listen address for HTTP-01 challenges — the ingress target port |
| `ADMIN_ADDR` | `:8081` | Listen address for `/healthz` and `/status`; keep it off the ingress |
| `NOTIFY_EMAIL_ENABLED` | `false` | Enable SMTP error notifications |
| `SMTP_HOST` | — | SMTP server hostname |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USERNAME` | — | SMTP username |
| `SMTP_PASSWORD` | — | SMTP password |
| `SMTP_FROM` | `$EMAIL` | Notification sender address |
| `SMTP_TO` | `$EMAIL` | Notification recipient address |

### Azure DNS (DNS-01)

With `CHALLENGE=dns-01` and the default `DNS_PROVIDER=azure`, records are written with lego's [Azure DNS provider](https://go-acme.github.io/lego/dns/azuredns/), configured by its own variables and authenticated with the same managed identity as Key Vault:

| Variable | Description |
| --- | --- |
| `AZURE_SUBSCRIPTION_ID` | Subscription holding the DNS zone |
| `AZURE_RESOURCE_GROUP` | Resource group of the DNS zone |
| `AZURE_ZONE_NAME` | Zone name, when it can't be derived from the domain (e.g. a delegated subzone) |
| `AZURE_ENVIRONMENT` | `public` (default), `china` or `usgovernment` |

### Authentication

Uses [`DefaultAzureCredential`](https://pkg.go.dev/github.com/Azure/azure-sdk-for-go/sdk/azidentity#NewDefaultAzureCredential). In Container Apps, assign a managed identity with Key Vault Certificates Officer (plus Key Vault Secrets Officer for ACME account persistence) — no credentials in environment variables needed. For local runs or CI, fall back to a service principal via `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET`.

### Endpoints

| Port | Path | Description |
| --- | --- | --- |
| 8080 (`HTTP_ADDR`) | `/.well-known/acme-challenge/*` | HTTP-01 challenge responses for Let's Encrypt; nothing else is served here |
| 8081 (`ADMIN_ADDR`) | `/healthz` | Liveness probe — always `200` while the process runs |
| 8081 (`ADMIN_ADDR`) | `/status` | Outcome of the last renewal cycle as JSON: `healthy`, `last_check`, `last_success`, `last_error`, `consecutive_failures`, `next_check`, `certificate_expires` |

`/status` carries raw error messages (vault names, CA responses), so it sits on a port the ingress does not expose. Point the Container Apps liveness probe at `8081` `/healthz`.

## Recipes

### Test against the Let's Encrypt staging CA

Point `ACME_CA_URL` at the staging directory until the routing and DNS are proven. Staging certificates are not trusted by browsers, but the flow is identical and its rate limits are far higher:

```bash
ACME_CA_URL=https://acme-staging-v02.api.letsencrypt.org/directory
```

To switch to production, remove the variable. Every certificate is tagged in Key Vault with the directory it came from (`acme-ca`), so the next cycle sees the staging certificate and replaces it. Certificates imported before 2.0.0 have no tag: delete the staging one or set a new `AZURE_CERT_NAME`.

### Wildcard certificate as a scheduled job (DNS-01)

A daily job checks the certificate and renews it when due; between runs nothing is running. Give a user-assigned identity **Key Vault Certificates Officer** and **Key Vault Secrets Officer** on the vault and **DNS Zone Contributor** on the zone, then:

```bash
az containerapp job create \
  --name acme-azure \
  --resource-group mygroup \
  --environment myenv \
  --image ghcr.io/emilgruzalski/acme-azure:2.0 \
  --trigger-type Schedule \
  --cron-expression "17 3 * * *" \
  --replica-timeout 900 \
  --replica-retry-limit 0 \
  --mi-user-assigned <identity-resource-id> \
  --env-vars \
    DOMAINS="*.example.com,example.com" \
    CHALLENGE=dns-01 \
    RUN_ONCE=true \
    AZURE_KEYVAULT_NAME="<keyvault-name>" \
    AZURE_SUBSCRIPTION_ID="<subscription-id>" \
    AZURE_RESOURCE_GROUP="<dns-zone-resource-group>" \
    AZURE_CLIENT_ID="<identity-client-id>"
```

`AZURE_CLIENT_ID` tells `DefaultAzureCredential` which user-assigned identity to use. The cron expression is in UTC; pick an odd minute so that not every deployment hits Let's Encrypt on the hour. A failed run exits with code 1, so it shows up as a failed execution in the job's history, and is tried again at the next schedule — `--replica-retry-limit 0` keeps Container Apps from re-running it straight away, which would only double the failed validations counted against Let's Encrypt's limits. A single run keeps no state between executions, so with notifications on, every failed run sends one email. Bind the certificate to the environment once, as in [Bind the certificate](#bind-the-certificate-in-container-apps). The same setup as a template, with the identity and role assignments: [`examples/bicep/job-dns01`](examples/bicep/job-dns01/main.bicep) or [`examples/terraform/job-dns01`](examples/terraform/job-dns01/main.tf).

### Get an email when a cycle fails

```bash
NOTIFY_EMAIL_ENABLED=true
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-password   # App Password, not your account password
```

Notifications go to `SMTP_TO` (default: `EMAIL`) from `SMTP_FROM` (default: `EMAIL`). One message goes out when renewal starts failing, a reminder at most once a day while it keeps failing, and one when it recovers — retries in between send nothing. Port `465` uses implicit TLS; any other port upgrades with STARTTLS when the server offers it. The app refuses to start when notifications are on but the SMTP settings are incomplete. Store `SMTP_PASSWORD` as a Container Apps secret, not a plain environment variable. With `RUN_ONCE` each run starts afresh, so every failed run sends one message.

### Get alerted independently of this tool

The app can only report its own failures while it is running. For an alarm that also covers "the container was deleted" or "the job never ran", subscribe to the Key Vault's own [Event Grid events](https://learn.microsoft.com/azure/event-grid/event-schema-key-vault):

```bash
az eventgrid event-subscription create \
  --name acme-cert-events \
  --source-resource-id "$(az keyvault show --name <keyvault-name> --query id --output tsv)" \
  --included-event-types Microsoft.KeyVault.CertificateExpired Microsoft.KeyVault.CertificateNewVersionCreated \
  --endpoint <webhook-url>
```

- `CertificateNewVersionCreated` fires on every import — the positive signal that a renewal happened.
- `CertificateExpired` is the last-resort alarm: renewal has been failing for the whole renewal window.
- Don't alert on `CertificateNearExpiry`. Key Vault raises it 30 days before expiry, which is exactly when renewal of a 90-day certificate begins, so it fires on every healthy cycle.

As a scheduled job, a failed run is also a failed execution: `az containerapp job execution list --name acme-azure --resource-group mygroup`.

### Run locally

```bash
docker run -d \
  -p 80:8080 -p 8081:8081 \
  -e DOMAINS="dev.example.com,prd.example.com" \
  -e AZURE_TENANT_ID="<tenant-id>" \
  -e AZURE_CLIENT_ID="<client-id>" \
  -e AZURE_CLIENT_SECRET="<client-secret>" \
  -e AZURE_KEYVAULT_NAME="<keyvault-name>" \
  ghcr.io/emilgruzalski/acme-azure:2.0
```

Port 80 must be publicly reachable for the ACME challenge — running locally without a tunnel won't get you a certificate, but is fine for testing startup and `http://localhost:8081/healthz`.

### Build the image from source

```bash
docker build -t acme-azure .
```

## How it works

Runs in the same environment as your apps: as a scheduled job with DNS-01, where nothing is routed to it at all, or as a container app of its own with HTTP-01, pictured below. There, an HTTP route configuration on the environment sends `/.well-known/acme-challenge/*` to this container; everything else hits your apps normally.

```text
                  ┌─ Azure Container Apps Environment ──────────────┐
                  │                                                 │
                  │   UI app (dev.example.com)                      │
  Internet ─► LB ─┼─► UI app (prd.example.com)                      │
                  │   acme-azure   :8080 challenges, :8081 status  │
                  │        │                                        │
                  │        │ PFX import                             │
                  │        ▼                                        │
                  │   Azure Key Vault ◄─── cert binding (ACA reads) │
                  └─────────────────────────────────────────────────┘

  Routing inside the environment:
    /.well-known/acme-challenge/*   →   acme-azure
    everything else                 →   UI apps
```

On each cycle (default: 24h):

1. Check the certificate in Key Vault — renew when it is missing, came from another ACME directory, its names differ from `DOMAINS` (one added or removed), it is in the last third of its lifetime (or within `RENEW_BEFORE_DAYS`), or the CA's renewal information says it is time; otherwise skip and sleep. The log line `certificate renewal needed` says which. A transient Key Vault error aborts the cycle instead of triggering a needless reissue.
2. Request a new certificate from Let's Encrypt, marked as replacing the current one.
3. Prove control of each domain. With HTTP-01, Let's Encrypt calls `http://<domain>/.well-known/acme-challenge/<token>` — the ingress routes it here, and the container responds with the token. With DNS-01, a TXT record `_acme-challenge.<domain>` is created in Azure DNS, checked for propagation, and deleted once validated.
4. Convert PEM → PFX in memory (no OpenSSL, handles RSA and ECDSA).
5. Import the PFX into Key Vault, tagged `acme-ca=<directory URL>`. Container Apps picks it up for custom domain bindings within 12 hours.

If any step fails, an error notification goes out (when SMTP is configured) and the cycle retries after `RETRY_INTERVAL` (default: 1h), then 2h, 4h and so on up to the check interval, so a broken ingress or DNS record costs a few failed validations a day rather than one an hour. Nothing is contacted at startup: the ACME account key is read from Key Vault, the CA's directory fetched, the DNS provider set up (the Azure one looks your zones up in Azure Resource Graph) and the account registered by the first cycle that needs them, so a Key Vault, CA or Azure outage when the container starts is retried the same way instead of crash-looping. All waits are randomized by ±10% (a 24h interval lands anywhere between 21.6h and 26.4h), so instances started together, such as several apps rolled out by one pipeline, drift apart instead of contacting Let's Encrypt at the same moment every day. The outcome of the last cycle is exposed as JSON at `/status`.

**Renewal timing.** Let's Encrypt is shortening certificate lifetimes from 90 to 45 days, and offers 6-day certificates, so the renewal window follows the certificate instead of a fixed number of days. On top of that, every cycle asks the CA for its [renewal information](https://www.rfc-editor.org/rfc/rfc9773.html) (ARI): a window in which it would like the certificate renewed, which it moves forward when it has to revoke certificates early. The certificate is renewed once its slot in that window is due before the next check; the slot is derived from the certificate's serial number, so it stays put between cycles while different certificates spread across the window. The CA's window leads and the expiry rule is the fallback: its default (the last third of the lifetime) waits for the window to open, unless the window would open with less than half of that period left, and it decides alone when the CA does not offer ARI or the request fails. An explicit `RENEW_BEFORE_DAYS` does not wait.

The renewal order names the certificate it replaces. Let's Encrypt [exempts such a renewal from its rate limits](https://letsencrypt.org/docs/rate-limits/) when it is made inside the suggested window, by the ACME account that holds the certificate, for at least one of the same names — so keep the account key persisted (`Key Vault Secrets Officer`) and leave `RENEW_BEFORE_DAYS` unset. A renewal outside the window, or a reissue because `DOMAINS` changed, counts against the limits like any other order. As a scheduled job, keep `CHECK_INTERVAL` equal to the schedule so "before the next check" means what it says.

The ACME account key is persisted as a Key Vault secret (default name: `acme-account-key`), so restarts reuse the same Let's Encrypt account instead of registering a new one each time — Let's Encrypt rate-limits new registrations per IP.

## Troubleshooting

**HTTP-01 challenge fails**
Let's Encrypt couldn't reach port 80. Check that the HTTP route configuration sends `/.well-known/acme-challenge/*` to this container and that the domains are bound to it, DNS for all domains resolves to the load balancer, and nothing is blocking inbound port 80.

**DNS-01 fails with `AuthorizationFailed` or the zone is not found**
The identity lacks **DNS Zone Contributor** on the zone, or `AZURE_SUBSCRIPTION_ID` / `AZURE_RESOURCE_GROUP` point elsewhere. For a delegated subzone set `AZURE_ZONE_NAME`. A propagation timeout usually means the resolver the container uses sees a different (private) view of the zone: set `DNS_RESOLVERS` to public resolvers.

**Key Vault access denied**
The identity (managed or service principal) is missing the `Key Vault Certificates Officer` role assignment on the vault. If the vault is still on the legacy access policy model, the equivalent permissions are `get` and `import` on certificates. A warning about the ACME account key means the identity additionally lacks `Key Vault Secrets Officer` (`get`/`set` on secrets) — renewal still works, but each restart registers a new Let's Encrypt account. Only a permission error (403) falls back like this; any other failure reading the key fails the cycle and is retried, so an outage never switches accounts behind your back.

**Is it healthy right now?**
`GET :8081/status` (from inside the environment, or with `docker run -p 8081:8081` locally) returns the outcome of the last renewal cycle as JSON (`healthy`, `last_check`, `last_success`, `last_error`, `consecutive_failures`), when the next one runs (`next_check`) and when the certificate in Key Vault expires (`certificate_expires`). `/healthz` is a pure liveness probe and always returns 200 while the process runs.

**Certificate not updating in Container Apps**
The import itself usually succeeds — a `certificate renewed` line in the container logs confirms it, while a failed import logs `certificate cycle failed` with `uploading to key vault: …`. Container Apps picks up a rotated Key Vault certificate within 12 hours of the import; the binding must reference the versionless secret URL (see [Bind the certificate](#bind-the-certificate-in-container-apps)).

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
cosign verify ghcr.io/emilgruzalski/acme-azure:2.0 \
  --certificate-identity-regexp '^https://github\.com/emilgruzalski/acme-azure/\.github/workflows/ci\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The identity pins the signer to the release job: `ci.yml` running on a `v*` version tag. A signature made by any other workflow or from a branch is rejected. To verify one specific release, pass its exact identity instead:

```bash
cosign verify ghcr.io/emilgruzalski/acme-azure:2.0.0 \
  --certificate-identity https://github.com/emilgruzalski/acme-azure/.github/workflows/ci.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Least privilege

The identity needs to write certificates and one secret, and with DNS-01 to write TXT records. The built-in roles that allow this are wider than that, so narrow what they are granted *on*:

- **Key Vault.** `Key Vault Certificates Officer` and `Key Vault Secrets Officer` apply to everything in the vault: in a shared vault this identity could read, overwrite and delete every other certificate and secret. Use a vault that holds only these certificates. That is also what Microsoft [recommends](https://learn.microsoft.com/azure/key-vault/general/rbac-guide#best-practices-for-individual-keys-secrets-and-certificates-role-assignments): one vault per application, roles assigned at vault scope rather than on single objects. The environment that serves the certificate only needs `Key Vault Secrets User` there.
- **DNS.** `DNS Zone Contributor` lets the identity change any record in the zone, not only `_acme-challenge`. If that is too much, keep the role off your real zone: create a small zone used for nothing but challenges (say `acme.example.net`), add a `CNAME` from `_acme-challenge.example.com` to a name in it, grant the role on that zone only and set `AZURE_ZONE_NAME` to it (and `AZURE_RESOURCE_GROUP` to its resource group). The DNS provider follows the `CNAME` and writes the TXT record where it points, and so does Let's Encrypt when it validates. The examples do not set this up, and this project's tests do not cover it.
- **Without the account key.** Leaving out `Key Vault Secrets Officer` works, at the price of a new Let's Encrypt account on every restart and renewals that no longer count as replacements (see [Renewal timing](#how-it-works)).

To report a vulnerability, follow [SECURITY.md](SECURITY.md) — please do not open a public issue.

## Support

- **Questions and bugs** — [GitHub Issues](https://github.com/emilgruzalski/acme-azure/issues); see [SUPPORT.md](SUPPORT.md) for what to include.
- **Changes between versions** — [CHANGELOG.md](CHANGELOG.md).
- **Contributing** — contributions are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, the end-to-end test and the pull request process. This project follows a [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).

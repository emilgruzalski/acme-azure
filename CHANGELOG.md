# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-13

The project is maintained again, under a new name: **acme-azure** (it was `acme-az-aca`). The "no longer maintained" notice is gone from the README.

Upgrading from 1.x takes three changes: the image name, the ports, and (only if you filter on it) the mail subject.

- **Image**: 2.0.0 and later are published as `ghcr.io/emilgruzalski/acme-azure`. The 1.x images stay where they were, at `ghcr.io/emilgruzalski/acme-az-aca`, and get no further updates; nothing moves on its own, so a deployment pinned to the old name keeps running 1.x. The signer identity for `cosign verify` changes with the repository: `https://github.com/emilgruzalski/acme-azure/.github/workflows/ci.yml@refs/tags/vX.Y.Z` (1.x images still verify against the old `acme-az-aca` identity).
- **Repository**: `github.com/emilgruzalski/acme-azure`. GitHub redirects the old URL. The Go module path, the binary (`/acme-azure`) and the entry point (`cmd/acme-azure`) follow the new name; settings and Key Vault contents are unaffected.
- **Ports**: see the first two entries under *Changed*.

### Changed

- `RENEW_BEFORE_DAYS` now defaults to **a third of the certificate's lifetime** instead of a fixed 30 days: unchanged for 90-day certificates, 15 days for the 45-day certificates Let's Encrypt is moving to, 2 days for 6-day ones (a fixed 30 days would reissue those on every cycle). An explicit value is used as is.
- **Breaking:** HTTP-01 challenges are served on port `8080` (`HTTP_ADDR`) instead of `80`, so the `nonroot` image no longer depends on the runtime allowing unprivileged processes to bind ports below 1024. Set the Container Apps ingress `--target-port 8080`; the public port stays 80.
- **Breaking:** `/healthz` and `/status` moved to a separate admin listener on port `8081` (`ADMIN_ADDR`), which the ingress does not expose. `/status` reports raw error messages (vault names, CA responses), and until now anyone on the internet could read them. Point liveness probes at `8081`.
- Failed cycles retry with exponential backoff: `RETRY_INTERVAL` (default 1h), then twice that after each further failure, up to `CHECK_INTERVAL`. A broken ingress rule or DNS record used to cost a failed Let's Encrypt validation, and a notification email, every hour.
- Error emails are sent once when a failure streak starts, as a reminder at most once a day while it lasts, and once more on recovery ("Certificate renewal recovered"), instead of after every failed cycle. The streak is tracked by count and time rather than by comparing error texts, which differ between attempts (a failed validation quotes the challenge token). Messages carry `Date` and `Message-ID` headers and an `[acme-azure]` subject prefix.
- Nothing is contacted at startup any more. The ACME account key is read from Key Vault, the CA's directory fetched, the DNS-01 provider set up (the Azure DNS one queries Azure Resource Graph for the zones) and the account registered by the first cycle that needs them, and whatever failed is tried again on the next cycle. A Key Vault, Azure or Let's Encrypt outage while the container starts now fails one cycle, which is retried, instead of crash-looping the process.
- Reading the ACME account key falls back to an ephemeral account only when the identity lacks permission (403). Any other failure (an outage, throttling) fails the cycle and is retried; it used to switch silently to a new Let's Encrypt account for the life of the process.
- The renewal check compares the certificate's names with `DOMAINS` exactly: removing a domain now reissues too (before, only a missing one did), and a wildcard such as `*.example.com` in `DOMAINS` is matched as written. The log line `certificate renewal needed` says why.
- `EMAIL` is optional. Let's Encrypt stopped sending expiry emails in 2025; it remains the default sender and recipient of notifications.
- `DOMAINS` is trimmed, lowercased and de-duplicated, so `a.example.com, b.example.com` (with a space) works.
- With `NOTIFY_EMAIL_ENABLED=true`, incomplete SMTP settings now stop the app at startup instead of failing each notification.
- README restructured: introduction with key features, Requirements, Quick start, Configuration (now with an Endpoints table), Recipes (staging CA, email notifications, running locally, building from source), How it works, Troubleshooting, Security, Support and License. The Development section moved to CONTRIBUTING.md; added Security scan, release and license badges.

### Added

- [`examples/`](examples/README.md): Bicep and Terraform templates for both setups, each with a user-assigned identity and its role assignments, starting on the staging CA. `bicep/job-dns01` is a scheduled Container Apps job issuing over DNS-01 (Key Vault roles plus DNS Zone Contributor on the zone, which may be in another resource group). `bicep/app-http01` is the long-running container with an HTTP route configuration sending `/.well-known/acme-challenge/*` to it and the rest to your app. The Terraform versions (`terraform/job-dns01`, `terraform/app-http01`) create the same resources with `azurerm` 4.x, plus `azapi` for the route configuration. The Bicep ones build and lint cleanly with Bicep 0.49 and the Terraform ones pass `terraform validate`; none is deployed by CI or has been applied to a real subscription yet.
- README: HTTP-01 now says how the challenge path is routed — an HTTP route configuration on the environment, with the custom domains bound to it rather than to the app — instead of an unexplained "ingress rule". New recipe for alerting independently of the app through Key Vault's Event Grid events (`CertificateExpired`, `CertificateNewVersionCreated`; not `CertificateNearExpiry`, which fires just as a healthy renewal begins).
- README: the quick start now leads to a working setup. It creates the identity and its Key Vault roles first, then offers the DNS-01 job or the HTTP-01 app, and for HTTP-01 walks through the route configuration (`routing.yml`, `az containerapp env http-route-config create`) and binding the certificate to it. The single `az containerapp create --ingress external` it used to show did not route any challenge to the container. The tool is no longer called a sidecar (it is a job or a container app of its own), and the examples pin the image to `2.0` instead of `latest`.
- README: new [Least privilege](README.md#least-privilege) section. The Key Vault roles cover the whole vault, so use a vault that holds only these certificates; `DNS Zone Contributor` covers the whole zone, which a `CNAME` from `_acme-challenge` into a zone used only for challenges (with `AZURE_ZONE_NAME`) avoids.
- **ACME Renewal Information** ([RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html), `ARI_ENABLED`, on by default): each cycle asks the CA for its suggested renewal window and renews once the certificate's slot in it is due before the next check, so a CA-initiated early renewal (e.g. ahead of a revocation) is picked up without waiting for the expiry rule. The slot is derived from the certificate's serial number: stable between cycles, spread across certificates. The CA's window leads: the default expiry rule waits for it to open (unless that would leave less than half of the rule's period), while an explicit `RENEW_BEFORE_DAYS` does not wait. Renewal orders are marked as replacing the current certificate; Let's Encrypt exempts such a renewal from its rate limits when it is made inside the suggested window by the account that holds the certificate. If the CA rejects the mark (a certificate issued by another account), the order is retried without it. A window the CA returns empty or inverted is ignored rather than read as "renew now".
- `KEY_TYPE` (`rsa2048` default, `rsa3072`, `rsa4096`, `ec256`, `ec384`) and `ACME_PROFILE` (e.g. `tlsserver`, `shortlived` at Let's Encrypt).
- `/status` reports `certificate_expires`, `next_check` and `consecutive_failures`.
- **DNS-01 challenges** (`CHALLENGE=dns-01`) through Azure DNS (`DNS_PROVIDER=azure`, lego's `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, `AZURE_ZONE_NAME`), authenticated with the same managed identity as Key Vault, or through any DNS behind a webhook (`DNS_PROVIDER=httpreq`). This brings **wildcard certificates** and **internal-only environments**, which neither HTTP-01 nor the managed certificates of Container Apps can serve. `DNS_RESOLVERS` and `DNS_PROPAGATION_WAIT` tune the propagation check. With DNS-01 no public listener is opened. Wildcard domains with HTTP-01 are rejected at startup.
- **Single-run mode** (`RUN_ONCE=true`) for scheduled Container Apps jobs: one cycle, then exit `0` (certificate valid or renewed) or `1` (cycle failed), with no admin listener.
- README: binding the Key Vault certificate in Container Apps (environment identity, versionless secret URL, `hostname bind`); troubleshooting now says a rotated certificate is applied within 12 hours, as documented, rather than "a few minutes". When to use this instead of managed certificates, requirements per challenge type, Azure DNS settings, a recipe for a wildcard certificate as a scheduled job, DNS-01 troubleshooting.
- e2e: the valid-certificate run consults ARI; the renewal order replaces the previous certificate (checked in Pebble's log); `/status` carries the new fields.
- e2e: a wildcard certificate over DNS-01 in a single run (lego's httpreq provider via the mock, TXT records served by `pebble-challtestsrv`), and a second run that skips the valid certificate.
- Certificates are imported with an `acme-ca` tag holding the ACME directory URL. When `ACME_CA_URL` changes, typically from the staging to the production CA, the next cycle reissues instead of keeping the still-valid staging certificate. Certificates imported by earlier versions have no tag and are judged as before.
- `AZURE_KEYVAULT_URL`, the full vault URL, for Key Vaults outside the public cloud (Azure China, Azure Government). `AZURE_KEYVAULT_NAME` still works and assumes `vault.azure.net`.
- SMTP over implicit TLS when `SMTP_PORT` is `465`.
- e2e: a removed domain triggers a reissue; the certificate carries its CA tag; `/status` is not served on the challenge port; a CA outage at startup fails the cycle without exiting and the retry recovers.
- Community health files: [CONTRIBUTING.md](CONTRIBUTING.md) (development setup, coding guidelines, pull request and release process), [SECURITY.md](SECURITY.md) (private vulnerability reporting and supported versions), [SUPPORT.md](SUPPORT.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1), issue forms for bug reports and feature requests, and a pull request template.

### Fixed

- README: switching from the staging to the production CA now says to delete the staging certificate or change `AZURE_CERT_NAME` — the renewal check does not look at the issuer, so a valid staging certificate was kept. Troubleshooting refers to the log lines the app actually writes (`certificate renewed`, `uploading to key vault`) instead of a nonexistent `importing certificate`.

### Security

- Go 1.27.4 → 1.27.5 and `golang.org/x/net` `v0.62.0` → `v0.64.0`, fixing [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) in HTTP/2 (`net/http` and `x/net/http2`). `govulncheck` reports it as reachable through the Key Vault and identity clients and the HTTP listeners, and it failed the `govulncheck` job on every pull request. The `golang:1.27` builder in the Dockerfile and in the e2e mock is pinned to the digest carrying 1.27.5 (`69a6673`), and the `go` directive of both modules follows it. The other `golang.org/x/*` modules move with `x/net`: `crypto` `v0.60.0`, `mod` `v0.42.0`, `sync` `v0.25.0`, `sys` `v0.50.0`, `text` `v0.44.0`, `tools` `v0.52.0`.

## [1.3.2] - 2026-11-21

### Changed

- Bumped `github.com/Azure/azure-sdk-for-go/sdk/azcore` from `v1.23.3` to `v1.24.0` (Dependabot #42); the `golang.org/x/*` set moves with it: `crypto` `v0.58.0`, `net` `v0.62.0`, `sync` `v0.24.0`, `sys` `v0.49.0`, `text` `v0.43.0`, `tools` `v0.51.0`. The release adds tracing and SSE helpers this app does not use, and redacts request URLs in tracing spans and retry logs with the pipeline's query parameter allow list.
- Bumped `sdk/security/keyvault/azsecrets` from `v1.5.0` to `v1.5.1` (Dependabot #38). Requests now default to Key Vault API version `2026-04-01`; the app only stores and reads the ACME account key secret with it.
- Runtime base image `gcr.io/distroless/static:nonroot` digest `e2e927e` → `d620678` (Dependabot #33; #34 for the e2e mock). The only package change is `ca-certificates` `20250419` → `20250419+deb13u1`, which removes two roots from the CA bundle (150 → 148 certificates): Comodo `AAA Certificate Services` and `emSign ECC Root CA - G3`. The roots this app's TLS connections chain to are unchanged: ISRG Root X1/X2 (Let's Encrypt), DigiCert Global Root G2/G3 and Microsoft RSA/ECC Root 2017 (Key Vault, Entra ID). Sectigo certificates chain to `USERTrust RSA/ECC Certification Authority`, which also stay, so an SMTP server for error notifications with a Sectigo certificate still verifies.
- e2e: Pebble and `pebble-challtestsrv` `2.10.1` → `2.10.3` (Dependabot #40, #41). Test-only: locking and deadlock fixes in Pebble's order handling, ARI serial normalization and ML-DSA support.
- CI: `sigstore/cosign-installer` `v4.1.2` → `v4.1.3`, which installs Cosign v3.1.4, in `ci.yml` and `scan.yml` (Dependabot #39).

### Security

- Go 1.27.3 → 1.27.4, fixing [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) (CVE-2026-97054) in `net/http`: an HTTP/1 server could crash on a header race when a `MaxBytesReader` limit is exceeded. `govulncheck` reports it as reachable. It failed the `govulncheck` job on every Dependabot PR since 2026-11-11 and in the weekly `scan.yml` on `main`. The `golang:1.27` builder in the Dockerfile and in the e2e mock is pinned to the digest carrying 1.27.4 (`205c763`), and the `go` directive of both modules follows it. This supersedes Dependabot #36 and #37: their digest (`2920bb1`) is only a Debian refresh of the image that still ships Go 1.27.3.
- `golang.org/x/net` `v0.60.0` → `v0.62.0` (via `azcore`, above) fixes [CVE-2026-78661](https://avd.aquasec.com/nvd/cve-2026-78661) (HIGH, denial of service in `x/net/html` via crafted HTML input), which the Trivy image gate reported on the published image and which failed the `image` job of the weekly scan. This app does not parse HTML, but Trivy gates on module version, not reachability.

## [1.3.1] - 2026-11-04

### Changed

- The wait between renewal cycles (`CHECK_INTERVAL`, and `RETRY_INTERVAL` after a failure) is now randomized by ±10%, so a 24h interval lands anywhere between 21.6h and 26.4h. Until now every instance re-checked exactly one interval after its previous cycle, so apps deployed together by one pipeline, or restarted together by the platform, stayed in lockstep and contacted Let's Encrypt in the same second every day. Let's Encrypt asks ACME clients to renew at randomized times. Each cycle now logs when the next check is due.

### Security

- Bumped `github.com/go-jose/go-jose/v4` (indirect, via `lego`) from `v4.1.4` to `v4.1.7`. `v4.1.4` carries [CVE-2026-116587](https://avd.aquasec.com/nvd/cve-2026-116587) ([GHSA-mgcc-cww5-fp2q](https://github.com/go-jose/go-jose/security/advisories/GHSA-mgcc-cww5-fp2q), HIGH, denial of service via crafted RSA parameters in JWKs), which the Trivy image gate now reports. It failed the `image` job, and with it the `release` job, on every build. `govulncheck` did not report it as reachable, but Trivy gates on module version, not reachability. `v4.1.6` fixes it by capping the RSA modulus accepted in JWK parsing at 4096 bits; the ACME account key is RSA 2048, so this does not affect it. `v4.1.7` adds fixes for five more advisories: [GHSA-r39w-98wm-9pp6](https://github.com/go-jose/go-jose/security/advisories/GHSA-r39w-98wm-9pp6), [GHSA-27pc-rm86-68pq](https://github.com/go-jose/go-jose/security/advisories/GHSA-27pc-rm86-68pq), [GHSA-p9j4-2j95-j4rv](https://github.com/go-jose/go-jose/security/advisories/GHSA-p9j4-2j95-j4rv), [GHSA-v6h2-qj3f-2h6v](https://github.com/go-jose/go-jose/security/advisories/GHSA-v6h2-qj3f-2h6v) and [GHSA-c67m-wr4h-2ccg](https://github.com/go-jose/go-jose/security/advisories/GHSA-c67m-wr4h-2ccg). `v4.1.8` is skipped: it only adds ML-DSA support, which this app does not need.

## [1.3.0] - 2026-10-23

### Added

- End-to-end test ([`e2e/`](e2e)): the real image runs full renewal cycles against Pebble (Let's Encrypt's test CA, with real HTTP-01 validation) and a mock Key Vault and managed identity endpoint. The mock rejects a PFX whose key does not match the leaf or whose chain does not verify. It covers first issuance, a restart that reuses the account key, a reissue on a new domain, a renewal inside the window, a Key Vault outage, and SIGTERM. It runs in CI as the `e2e` job and gates the image push. Dependabot also tracks the mock's Go module, its Dockerfile and the pinned Pebble images.
- CI: the release job runs `cosign verify` right after `cosign sign`, against the exact identity it signs as (`ci.yml@refs/tags/<tag>`). A signature that cannot be verified now fails the job before the GitHub Release is created. Until now, signing was never checked.
- `scan.yml` verifies the signature of the published `:latest` image every week, before the Trivy rescan.

### Fixed

- `/status` now includes `last_error` after a failed cycle, as the README documents. The field was declared but never filled in, so a failing renewal showed only `"healthy": false` with no reason. The new end-to-end test caught it.

### Changed

- Source layout: the entry point moves to `cmd/acme-az-aca/` and the logic into packages under `internal/` (`config`, `acme`, `keyvault`, `pfx`, `notify`), so the repo root holds only project files. Behavior is unchanged, and the binary and image are built the same way except for the package path (`go build ./cmd/acme-az-aca`). `acme.NewClient` now takes the ACME account key instead of a Key Vault client, so the ACME package no longer depends on Azure.
- README: the `cosign verify` example now pins the signer identity to `ci.yml` on a `vX.Y.Z` tag. The old `--certificate-identity-regexp 'https://github.com/emilgruzalski/acme-az-aca/'` was unanchored and accepted a signature from any workflow on any branch of the repo. Checked against the published `1.2.4`, `1.2.5`, `1.2.6` and `latest` images: the new identity still verifies all of them, and a signature from another workflow is rejected.

## [1.2.6] - 2026-10-22

### Changed

- Bumped `github.com/Azure/azure-sdk-for-go/sdk/azcore` from `v1.23.1` to `v1.23.3` and `sdk/azidentity` from `v1.14.1` to `v1.15.0` (Dependabot #27, #28); `sdk/internal` `v1.12.0` → `v1.13.0` and `microsoft-authentication-library-for-go` `v1.8.0` → `v1.10.1` come along as their requirements. The `azidentity` release adds Azure Arc user-assigned identities and `WorkloadIdentityCredential` identity binding, and hardens the Service Fabric managed-identity endpoint; none of that changes how this app authenticates (`DefaultAzureCredential` in Container Apps).
- Bumped `software.sslmate.com/src/go-pkcs12` from `v0.7.3` to `v0.7.4` (Dependabot #26).
- Runtime base image `gcr.io/distroless/static:nonroot` digest `f7f8f72` → `e2e927e` (Dependabot #22). Package changes: `base-files` `13.8+deb13u6` → `13.8+deb13u7` and `tzdata` / `tzdata-legacy` `2026b` → `2026c`. `netbase` and `media-types` are unchanged, and the CA bundle is byte-identical (150 certificates, same hash), so the set of roots the ACME client trusts does not move.
- CI: `anchore/sbom-action` `v0.24.2` → `v0.24.3` (Dependabot #25, already merged to `main`).
- CI: `golangci-lint` `v2.13.2` → `v2.15.0`. On Go 1.27.3, v2.13.2 fails every package with `typecheck` errors because it cannot read the toolchain's newer export data (`export data version 5 is greater than maximum supported version 4`). v2.15.0 reads it and reports no issues.

### Security

- Go 1.27.1 → 1.27.3, fixing [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in `crypto/x509`, which `govulncheck` reports as reachable. The Dockerfile `golang:1.27` builder is pinned to the digest carrying 1.27.3 (`f20d83a`). This supersedes Dependabot #23: its digest (`3680233`) was only a Debian refresh of the image that still ships Go 1.27.1.
- Bumped `golang.org/x/net` from `v0.58.0` to `v0.60.0`, fixing five advisories `govulncheck` reports as reachable: [GO-2026-6603](https://pkg.go.dev/vuln/GO-2026-6603), [GO-2026-6610](https://pkg.go.dev/vuln/GO-2026-6610), [GO-2026-6611](https://pkg.go.dev/vuln/GO-2026-6611), [GO-2026-6612](https://pkg.go.dev/vuln/GO-2026-6612) and [GO-2026-6617](https://pkg.go.dev/vuln/GO-2026-6617). These were already failing the `govulncheck` job on `main` and on every open Dependabot PR. The rest of the `golang.org/x/*` set moves with it: `crypto` `v0.57.0`, `mod` `v0.41.0`, `sync` `v0.23.0`, `sys` `v0.48.0`, `text` `v0.42.0`, `tools` `v0.49.0`.
- `govulncheck` still lists [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932) (the unmaintained `x/crypto/openpgp` package) as present in a required module. It has no fix, and this code never imports the package, so the job does not fail on it.

## [1.2.5] - 2026-09-10

### Changed

- Runtime base image `gcr.io/distroless/static:nonroot` digest `963fa6c` → `f7f8f72` (Dependabot). The only package change is `base-files` `13.8+deb13u5` → `13.8+deb13u6`, i.e. the Debian 13.5 → 13.6 point release; `netbase`, `media-types`, `tzdata` (2026b) and the CA bundle (150 certificates, identical hash) are unchanged, so nothing the ACME client trusts or resolves moves.

## [1.2.4] - 2026-09-10

### Changed

- Go 1.26.8 → 1.27.1. The Dockerfile builder moves to `golang:1.27` (Dependabot, pinned to the digest carrying 1.27.1) and the `go` directive follows it, so the `test` job, the image build and local builds all agree on the toolchain.
- Bumped `github.com/Azure/azure-sdk-for-go/sdk/azcore` from `v1.22.0` to `v1.23.1` and `sdk/azidentity` from `v1.13.1` to `v1.14.1`; `microsoft-authentication-library-for-go` `v1.7.2` → `v1.8.0` and `golang.org/x/net` `v0.57.0` → `v0.58.0` come along as their requirements. The Key Vault SDKs (`azcertificates`, `azsecrets` `v1.5.0`) are already current.
- CI: `golangci-lint` `v2.11.4` → `v2.13.2`, `anchore/sbom-action` `v0.24.0` → `v0.24.2`. Every other action in `ci.yml` and `scan.yml` was checked against its latest release and is already current (`checkout@v7`, `setup-go@v7`, `golangci-lint-action@v9`, `govulncheck-action@v1.1.0`, `setup-buildx-action@v4`, `login-action@v4`, `metadata-action@v6`, `build-push-action@v7`, `trivy-action@v0.36.0`, `codeql-action/upload-sarif@v4`, `cosign-installer@v4.1.2`, `download-artifact@v8`).

### Fixed

- CI: the Trivy image gate now enforces `severity: HIGH,CRITICAL` as written. With `format: sarif` the action was silently dropping the severity filter unless `limit-severities-for-sarif` is set, so `exit-code: 1` failed the job on any finding at any severity — which is what blocked v1.2.3 on two MEDIUMs. Trade-off: the SARIF uploaded to the Security tab is now limited to HIGH/CRITICAL too. Applies to `ci.yml` and `scan.yml`.
- CI: `govulncheck` now runs on the toolchain from `go.mod`. `golang/govulncheck-action` defaults `go-version-input` to `stable`, which `setup-go` prefers over `go-version-file`; blanking it makes the scan use the Go the shipped binary is actually built with instead of whatever is newest. Applies to `ci.yml` and `scan.yml`.

## [1.2.3] - 2026-09-10

### Changed

- Bumped `software.sslmate.com/src/go-pkcs12` from `v0.7.2` to `v0.7.3`.
- Bumped `golang.org/x/text` from `v0.38.0` to `v0.41.0`, fixing [GO-2026-5970](https://pkg.go.dev/vuln/GO-2026-5970) (infinite loop on invalid input in `norm`), reachable via `lego`'s certificate `Obtain` path.
- Bumped `golang.org/x/crypto` from `v0.53.0` to `v0.56.0`, clearing three `x/crypto/ssh` CVEs the Trivy image gate reports: [CVE-2026-56854](https://avd.aquasec.com/nvd/cve-2026-56854) (CRITICAL, auth bypass from unenforced source-address restrictions), plus [CVE-2026-56855](https://avd.aquasec.com/nvd/cve-2026-56855) and [CVE-2026-78662](https://avd.aquasec.com/nvd/cve-2026-78662) (MEDIUM, denial of service). This code never calls `ssh`, so `govulncheck` treats all three as unreachable, but the module is recorded in the binary's build info and Trivy gates on module version, not reachability. The rest of the `golang.org/x/*` set moves with it: `mod` `v0.38.0`, `net` `v0.57.0`, `sync` `v0.22.0`, `sys` `v0.47.0`, `tools` `v0.48.0`.
- Go 1.26.4 → 1.26.8, clearing six standard-library advisories reachable from this code: [GO-2026-6218](https://pkg.go.dev/vuln/GO-2026-6218), [GO-2026-6090](https://pkg.go.dev/vuln/GO-2026-6090), [GO-2026-6089](https://pkg.go.dev/vuln/GO-2026-6089) and [GO-2026-5026](https://pkg.go.dev/vuln/GO-2026-5026) in `net/http`, [GO-2026-6088](https://pkg.go.dev/vuln/GO-2026-6088) in `encoding/xml`, and [GO-2026-5972](https://pkg.go.dev/vuln/GO-2026-5972) in `encoding/asn1`. The `test` job and the image build take their toolchain from `go.mod`, so the `go` directive governs both. Note the `govulncheck` job does not: `golang/govulncheck-action` defaults `go-version` to `stable`, which overrides the `go-version-file: go.mod` the workflow passes, so that job runs on whatever Go is current (1.27.1 today) no matter what this directive says.
- Dockerfile `golang:1.26` builder digest refreshed to the image carrying Go 1.26.8, keeping the pinned base in step with the `go` directive so image builds don't fetch a toolchain at build time.


## [1.2.2] - 2026-06-15

### Added

- Multi-arch release images for `linux/amd64` and `linux/arm64`, published as a single manifest list. The Dockerfile cross-compiles from the build host's arch (`CGO_ENABLED=0`), so no QEMU emulation is involved.

## [1.2.1] - 2026-06-11

### Added

- CI security gates: `govulncheck` and a gating Trivy image scan (HIGH/CRITICAL) on every run; results are uploaded as SARIF to the GitHub Security tab.
- Release images get an SPDX SBOM, BuildKit SBOM/provenance attestations, and a keyless cosign signature.
- Weekly `scan.yml` workflow rescanning the published ghcr.io image and the Go dependencies, so CVEs discovered after a release surface without a commit.
- Release automation: pushing a `v*` tag creates a GitHub Release with the matching CHANGELOG section as notes and the SPDX SBOM attached as an asset.

### Changed

- CI is a repo-local workflow tailored to this app (gofmt and `go mod tidy` checks, vet, golangci-lint v2, race tests, Docker build with image push to ghcr.io on `v*` tags) instead of the shared reusable workflow.
- Go 1.26.4; all dependencies upgraded, notably `lego` v4.22 → v4.35 and the Azure Key Vault SDKs to v1.5.0.
- Dockerfile base images are pinned by digest (Dependabot keeps the digests fresh) and the binary is built with `-trimpath` for reproducibility.

### Removed

- `Makefile` — CI is self-contained now; locally the equivalents are `gofmt -l .`, `go vet ./...`, `golangci-lint run`, `go test -race -cover ./...`, and `go build`.

## [1.2.0] - 2026-06-10

### Added

- ACME account key is persisted as a Key Vault secret (`ACME_ACCOUNT_SECRET_NAME`, default `acme-account-key`), so restarts reuse the same Let's Encrypt account instead of registering a new one each time (LE rate-limits new registrations per IP). Requires `Key Vault Secrets Officer`; falls back to an ephemeral account with a warning when the role is missing. Set the variable to an empty string to disable.
- Renewal is now also triggered when the stored certificate doesn't cover every domain in `DOMAINS` (SAN check), not just on approaching expiry — adding a domain takes effect on the next cycle.
- `RETRY_INTERVAL` env var (default `1h`) — a failed cycle retries after this delay instead of waiting out the full `CHECK_INTERVAL`.
- `/status` endpoint returning the last cycle outcome as JSON (`healthy`, `last_check`, `last_success`, `last_error`).
- Config validation: `CHECK_INTERVAL`/`RETRY_INTERVAL` must be positive (a non-positive interval previously panicked the ticker), `RENEW_BEFORE_DAYS` must not be negative.
- Dependabot updates for Go modules, GitHub Actions, and the Docker base images; CI also runs on pushes to `main`.

### Changed

- **Breaking:** default `AZURE_CERT_NAME` renamed from `wildcard-cert` to `acme-cert` (HTTP-01 cannot issue wildcard certificates, so the old name was misleading). Deployments relying on the default must set `AZURE_CERT_NAME=wildcard-cert` explicitly to keep the existing certificate binding.
- A transient Key Vault error during the renewal check now aborts the cycle (notifying and retrying after `RETRY_INTERVAL`) instead of proceeding with an unnecessary reissue that burned Let's Encrypt duplicate-certificate rate limits. A missing certificate (404) still triggers initial issuance.
- SMTP notifications use an explicit client with a 30s session deadline — `smtp.SendMail` dials with no timeout, so a hung SMTP server could stall the renewal loop indefinitely.

## [1.1.0] - 2026-05-14

### Added

- `ACME_CA_URL` env var — switch between LE production and staging without a rebuild
- `Makefile` (build, test, vet, fmt, tidy, docker, clean)
- `ReadHeaderTimeout` on the HTTP challenge listener

### Changed

- Config loading uses `kelseyhightower/envconfig` (struct tags, single `config` struct)
- Sources split per concern: `config.go`, `acme.go`, `main.go`
- HTTP server errors flow through a channel instead of `os.Exit` from a goroutine

### Removed

- `docs/architecture.svg` (replaced by an inline ASCII diagram in the README)
- Bespoke env helpers and the separate `emailConfig` type
- Duplicate `ENV` defaults from the Dockerfile and the stale legacy Azure SDK dependency

## [1.0.0] - 2026-03-10

Initial release.

- Let's Encrypt issuance and renewal via ACME HTTP-01
- In-memory PEM-to-PFX conversion (RSA and ECDSA), no OpenSSL dependency
- Azure Key Vault import via `DefaultAzureCredential` (Managed Identity or Service Principal)
- Optional SMTP error notifications
- Distroless non-root image, structured `log/slog` output

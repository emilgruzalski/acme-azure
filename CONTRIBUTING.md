# Contributing to acme-az-aca

Thank you for your interest in contributing! This project welcomes contributions and suggestions: bug reports, documentation fixes, tests and code changes alike.

This project has adopted a [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold it.

- [Ways to contribute](#ways-to-contribute)
- [Development](#development)
- [Pull requests](#pull-requests)
- [Releasing](#releasing)
- [Licensing](#licensing)

## Ways to contribute

- **Questions and problems running the container** — see [SUPPORT.md](SUPPORT.md) and the [Troubleshooting](README.md#troubleshooting) section first.
- **Bugs** — open an issue with the [bug report form](https://github.com/emilgruzalski/acme-az-aca/issues/new?template=bug_report.yml). Search the [existing issues](https://github.com/emilgruzalski/acme-az-aca/issues) before filing a new one.
- **Feature requests** — open an issue with the [feature request form](https://github.com/emilgruzalski/acme-az-aca/issues/new?template=feature_request.yml) describing the problem you want to solve, not only the solution.
- **Security vulnerabilities** — **do not open a public issue**. Follow [SECURITY.md](SECURITY.md).
- **Code and documentation** — pull requests are welcome. For anything larger than a small fix (a new configuration option, a new dependency, a change to the renewal logic or to what is written to Key Vault), please open an issue first so we can agree on the approach before you spend time on it.

## Development

### Prerequisites

- [Go](https://go.dev/dl/) — the version in the `go` directive of [`go.mod`](go.mod); with `GOTOOLCHAIN=auto` (the default) Go downloads it for you.
- [golangci-lint](https://golangci-lint.run/) v2 — CI pins the exact version in [`ci.yml`](.github/workflows/ci.yml).
- [Docker](https://docs.docker.com/get-docker/) with Compose and [jq](https://jqlang.org/) — only for the end-to-end test and image builds.

No Azure subscription or public endpoint is needed to develop and test: the end-to-end test runs against a local ACME CA and a mock Key Vault.

### Build and test

Plain Go tooling, no build system:

```bash
go test -race -cover ./...     # unit tests
go vet ./...                   # static analysis
gofmt -l .                     # formatting check (prints nothing when clean)
go mod tidy -diff              # go.mod / go.sum are tidy
golangci-lint run              # lint
go build ./cmd/acme-az-aca     # binary
docker build -t acme-az-aca .  # image
e2e/run.sh                     # end-to-end test (Docker + jq)
```

Run them before opening a pull request. CI runs the same checks plus `govulncheck` and a Trivy scan of the image, which fails the build on HIGH/CRITICAL findings that have a fix available.

### Layout

```text
cmd/acme-az-aca/    entry point: wiring, renewal loop, HTTP server, /status
internal/config/    environment variables → Config, with validation
internal/acme/      lego client, ACME account, HTTP-01 challenge handler
internal/keyvault/  renewal decision, ACME account key, certificate import
internal/pfx/       PEM → PFX conversion, private key parsing
internal/notify/    SMTP error notifications
e2e/                end-to-end test (see below)
```

### End-to-end test

[`e2e/run.sh`](e2e/run.sh) builds the image and runs full renewal cycles against it, with no Azure account or public port needed. The app runs unchanged; [`e2e/compose.yaml`](e2e/compose.yaml) only redirects what it talks to:

- **ACME**: [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA, which really validates HTTP-01 against the app's port 8080. `pebble-challtestsrv` resolves the test domains to the app and serves the DNS-01 TXT records, which the mock Key Vault sets through it as lego's `httpreq` provider. challtestsrv answers no SOA queries, so the DNS-01 steps use `DNS_PROPAGATION_WAIT` instead of lego's propagation check.
- **Key Vault and managed identity**: [`e2e/mockkv`](e2e/mockkv), served as `testkv.vault.azure.net` inside the compose network. It speaks the Key Vault protocol the SDK uses, including the 401 bearer challenge, and the managed identity token endpoint Container Apps provides. On import it rejects a PFX whose key does not match the leaf or whose chain does not verify to Pebble's root.

The scenarios are: first issuance (with the ACME account key persisted), a restart that reuses the key and skips a valid cert, a reissue when a domain is added to `DOMAINS`, a renewal inside the `RENEW_BEFORE_DAYS` window, a Key Vault outage that aborts the cycle without requesting a cert and turns `/status` unhealthy, and a clean shutdown on SIGTERM. Real RBAC, the real vault's PFX parsing and Container Apps ingress are out of scope; test those against the Let's Encrypt staging CA (see [Testing against Azure](#testing-against-azure)).

`e2e/mockkv` is a separate Go module: after changing it, also run `go mod tidy -diff` and `go vet ./...` in that directory.

### Testing against Azure

To try a change in Azure, push the image to your own registry and deploy it as described in [Deploy to Azure Container Apps](README.md#deploy-to-azure-container-apps). **Always** set `ACME_CA_URL=https://acme-staging-v02.api.letsencrypt.org/directory` while testing, so you do not hit the Let's Encrypt production rate limits.

### Coding guidelines

- Format with `gofmt`; keep `go vet` and `golangci-lint` clean.
- New behaviour comes with tests; a bug fix comes with a test that fails without it. Prefer table-driven tests, and keep unit tests free of network access — the end-to-end test is the place for that.
- Log with `log/slog` using key/value pairs (`slog.Info("certificate renewed", "domains", cfg.Domains)`). Never log secrets, private keys, PFX contents or tokens.
- A new environment variable is parsed and validated in `internal/config`, documented in the [Configuration](README.md#configuration) table and mentioned in the changelog.
- Be conservative with dependencies: every module ends up in the image, its SBOM and the vulnerability scans. Explain a new dependency in the pull request.
- The image stays distroless, static (`CGO_ENABLED=0`) and `nonroot`.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change, with tests and documentation.
3. Add an entry under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for anything a user of the image would notice — behaviour, configuration, dependencies or the base image. The changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`).
4. Run the checks from [Build and test](#build-and-test).
5. Open a pull request and fill in the template. Keep it focused on one change; unrelated refactoring belongs in its own pull request.

Pull requests are squash-merged, so the title becomes the commit message on `main`. Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```text
feat: randomize renewal waits by ±10%
fix(keyvault): abort the cycle on a transient Key Vault error
docs: document the ACME account key secret
chore(deps): bump azcore to v1.24.0
```

Common types are `feat`, `fix`, `docs`, `test`, `refactor`, `ci` and `chore`. Mark breaking changes with `!` (`feat!: …`) and describe the migration in the pull request.

All checks must pass, and a code owner ([CODEOWNERS](.github/CODEOWNERS)) must approve the change before it is merged.

### Dependency updates

[Dependabot](.github/dependabot.yml) opens weekly pull requests for Go modules, GitHub Actions, the Docker base images and the e2e compose file. The maintainer usually bundles them into one pull request with a changelog entry.

## Releasing

Releases are cut by the maintainer:

1. Move the `## [Unreleased]` entries in [CHANGELOG.md](CHANGELOG.md) under a new `## [MAJOR.MINOR.PATCH] - YYYY-MM-DD` heading, following [Semantic Versioning](https://semver.org/spec/v2.0.0.html), and merge that to `main`.
2. Tag the merge commit and push the tag:

   ```bash
   git tag -a v1.4.0 -m "v1.4.0"
   git push origin v1.4.0
   ```

3. [CI](.github/workflows/ci.yml) runs all checks on the tag, builds the `linux/amd64` and `linux/arm64` image, pushes it to `ghcr.io/emilgruzalski/acme-az-aca` as `MAJOR.MINOR.PATCH`, `MAJOR.MINOR` and `latest` with SBOM and provenance attestations, signs it with cosign (keyless) and verifies the signature, then creates the GitHub Release with the changelog section as notes and the SPDX SBOM attached.

The weekly [Security scan](.github/workflows/scan.yml) re-verifies the signature of the published `latest` image and rescans it and the Go dependencies. A red run there means a new CVE affects the released image: fix it on `main` and cut a patch release.

## Licensing

This project is licensed under the [Apache License 2.0](LICENSE). Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in the project is licensed under the same terms, as described in section 5 of the license, without any additional terms or conditions. There is no Contributor License Agreement to sign.

# Security Policy

acme-azure handles private keys and writes certificates to Azure Key Vault, so security reports are handled ahead of other work.

## Supported versions

Security fixes are released for the latest minor version only. Pull the newest image (`ghcr.io/emilgruzalski/acme-azure:latest`, or the newest `MAJOR.MINOR` tag) to receive them.

| Version | Supported |
| --- | --- |
| Latest minor release (see [Releases](https://github.com/emilgruzalski/acme-azure/releases/latest)) | :white_check_mark: |
| Older releases | :x: |

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests or discussions.**

Report them privately through GitHub's [private vulnerability reporting](https://github.com/emilgruzalski/acme-azure/security/advisories/new) (*Security* tab → *Report a vulnerability*). Only the maintainer can see the report.

Please include as much of the following as you can, to help us understand the nature and scope of the issue:

- Type of issue (for example key or secret disclosure, abuse of the challenge handler, privilege escalation, a vulnerable dependency that is reachable from this code)
- Affected version or image digest
- Full paths of the source files related to the issue, or the location of the affected code (tag, branch, commit or direct URL)
- Any special configuration required to reproduce the issue (environment variables, identity and Key Vault setup — **never** include real credentials, keys or certificates)
- Step-by-step instructions to reproduce the issue
- Proof-of-concept or exploit code, if possible
- Impact of the issue, including how an attacker might exploit it

## What to expect

This project is maintained by one person in their spare time, so these are goals rather than guarantees:

- An acknowledgement of your report within **5 business days**.
- An initial assessment, and a fix timeline for confirmed issues, within **14 days**.
- Fixes are released as a patch version with a `Security` entry in the [CHANGELOG](CHANGELOG.md) and a [GitHub Security Advisory](https://github.com/emilgruzalski/acme-azure/security/advisories). With your permission, you will be credited in the advisory.

Please keep the report confidential until a fix is released or 90 days have passed, whichever comes first, and do not access, modify or delete data that is not yours while testing.

## Scope

In scope: the code in this repository and the images published to `ghcr.io/emilgruzalski/acme-azure`.

Out of scope — please report these upstream:

- Vulnerabilities in dependencies that are not reachable from this code: report them to the dependency. Known CVEs in dependencies and the base image are already tracked by Dependabot, `govulncheck` and the weekly Trivy scan; a pull request bumping the dependency is welcome.
- Azure Container Apps, Azure Key Vault or Microsoft Entra ID: report to the [Microsoft Security Response Center](https://msrc.microsoft.com/create-report).
- Let's Encrypt: see the [Let's Encrypt security contact](https://letsencrypt.org/contact/#security).

## Verifying images

Every release image is signed with cosign (keyless) and carries SBOM and provenance attestations. See [Security in the README](README.md#security) for the `cosign verify` command and deployment hardening recommendations.

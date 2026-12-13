# Support

## How to file issues and get help

This project uses [GitHub Issues](https://github.com/emilgruzalski/acme-azure/issues) to track bugs and feature requests. Please search the existing issues before filing a new one to avoid duplicates. For new issues, use one of the issue forms:

- [Bug report](https://github.com/emilgruzalski/acme-azure/issues/new?template=bug_report.yml) — something does not work as documented.
- [Feature request](https://github.com/emilgruzalski/acme-azure/issues/new?template=feature_request.yml) — a new capability or a change in behaviour.

Before opening an issue, please check:

1. The [Troubleshooting](README.md#troubleshooting) section of the README — it covers failed HTTP-01 challenges, Key Vault access errors, rate limits and certificates that do not show up in Container Apps.
2. The container logs and the `GET /status` endpoint, which reports the outcome of the last renewal cycle.
3. That you are running the [latest release](https://github.com/emilgruzalski/acme-azure/releases/latest) — the issue may already be fixed (see the [CHANGELOG](CHANGELOG.md)).

When you post logs, **remove secrets, tokens, private keys and PFX passwords** first. Domain and vault names may be replaced with placeholders.

For **security vulnerabilities**, do not open an issue — follow [SECURITY.md](SECURITY.md).

## Support policy

acme-azure is an independent open-source project maintained in spare time. Support is best-effort through GitHub Issues; there is no commercial support or service-level agreement. It is not an official Microsoft or Let's Encrypt product.

Problems with Azure itself (subscriptions, Container Apps, Key Vault, managed identities) belong with [Azure support](https://azure.microsoft.com/support/options/); problems with Let's Encrypt itself belong in the [Let's Encrypt community forum](https://community.letsencrypt.org/).

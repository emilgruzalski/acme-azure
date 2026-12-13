# Deployment examples

Bicep templates for the two ways of running acme-az-aca. Both expect an existing Container Apps environment and a Key Vault that uses the Azure RBAC permission model, create a user-assigned identity with the roles the app needs, and start on the Let's Encrypt **staging** CA.

| Example | Challenge | Runs as | Use it for |
| --- | --- | --- | --- |
| [`bicep/job-dns01`](bicep/job-dns01/main.bicep) | DNS-01 through Azure DNS | Scheduled Container Apps job, once a day | Wildcard certificates, internal-only environments, anything where you'd rather have nothing running between renewals |
| [`bicep/app-http01`](bicep/app-http01/main.bicep) | HTTP-01 | Long-running container app, one replica | Domains whose DNS is not in Azure DNS, served publicly by the same environment |

```bash
az deployment group create --resource-group mygroup \
  --template-file bicep/job-dns01/main.bicep \
  --parameters environmentName=myenv keyVaultName=myvault \
               dnsZoneName=example.com domains='*.example.com,example.com'
```

Once a run has succeeded against staging, redeploy with `acmeCaUrl=https://acme-v02.api.letsencrypt.org/directory`. The certificate is tagged with the directory it came from, so the next run replaces the staging certificate on its own.

## What each one creates

**`job-dns01`** — the identity; **Key Vault Certificates Officer** and **Key Vault Secrets Officer** on the vault; **DNS Zone Contributor** on the zone (through [`dns-role.bicep`](bicep/job-dns01/dns-role.bicep), because the zone is often in another resource group); the scheduled job with `CHALLENGE=dns-01` and `RUN_ONCE=true`.

**`app-http01`** — the identity and the two Key Vault roles; the container app (ingress on 8080 for challenges, liveness probe on 8081, exactly one replica); and an **HTTP route configuration** on the environment that sends `/.well-known/acme-challenge/*` to acme-az-aca and everything else to your app. Container Apps has no per-app path rules, so with HTTP-01 the custom domains are bound to the route configuration rather than to your app. It deploys in two steps — HTTP only first, HTTPS after the certificate exists — as described at the top of the template.

## After the first certificate

Add the Key Vault certificate to the environment and bind it, once; see [Bind the certificate in Container Apps](../README.md#bind-the-certificate-in-container-apps). The templates output `certificateSecretUrl`, the versionless URL to pass as `--akv-url`.

## Status of these templates

They compile and lint cleanly with Bicep 0.49 (`bicep build`, `bicep lint`) against the `2025-07-01` API of `Microsoft.App`, but are not deployed by CI. Treat them as a starting point and review them against your own naming, networking and policy rules.

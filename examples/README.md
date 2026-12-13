# Deployment examples

Bicep and Terraform templates for the two ways of running acme-az-aca. All of them expect an existing Container Apps environment and a Key Vault that uses the Azure RBAC permission model, create a user-assigned identity with the roles the app needs, and start on the Let's Encrypt **staging** CA.

| Setup | Challenge | Runs as | Use it for | Bicep | Terraform |
| --- | --- | --- | --- | --- | --- |
| `job-dns01` | DNS-01 through Azure DNS | Scheduled Container Apps job, once a day | Wildcard certificates, internal-only environments, anything where you'd rather have nothing running between renewals | [`bicep/job-dns01`](bicep/job-dns01/main.bicep) | [`terraform/job-dns01`](terraform/job-dns01/main.tf) |
| `app-http01` | HTTP-01 | Long-running container app, one replica | Domains whose DNS is not in Azure DNS, served publicly by the same environment | [`bicep/app-http01`](bicep/app-http01/main.bicep) | [`terraform/app-http01`](terraform/app-http01/main.tf) |

The Bicep and Terraform versions of a setup create the same resources with the same settings; pick the tool you already use.

```bash
# Bicep
az deployment group create --resource-group mygroup \
  --template-file bicep/job-dns01/main.bicep \
  --parameters environmentName=myenv keyVaultName=myvault \
               dnsZoneName=example.com domains='*.example.com,example.com'

# Terraform
cd terraform/job-dns01
export ARM_SUBSCRIPTION_ID=<subscription-id>
terraform init
terraform apply \
  -var resource_group_name=mygroup -var environment_name=myenv \
  -var key_vault_name=myvault -var dns_zone_name=example.com \
  -var 'domains=["*.example.com","example.com"]'
```

Once a run has succeeded against staging, deploy again with the production directory (`acmeCaUrl` / `acme_ca_url` set to `https://acme-v02.api.letsencrypt.org/directory`). The certificate is tagged with the directory it came from, so the next run replaces the staging certificate on its own.

## What each one creates

**`job-dns01`** — the identity; **Key Vault Certificates Officer** and **Key Vault Secrets Officer** on the vault; **DNS Zone Contributor** on the zone, which may be in another resource group (in Bicep through [`dns-role.bicep`](bicep/job-dns01/dns-role.bicep)); the scheduled job with `CHALLENGE=dns-01` and `RUN_ONCE=true`. A failed run is not retried at once: it waits for the next schedule.

**`app-http01`** — the identity and the two Key Vault roles; the container app (ingress on 8080 for challenges, liveness probe on 8081, exactly one replica); and an **HTTP route configuration** on the environment that sends `/.well-known/acme-challenge/*` to acme-az-aca and everything else to your app. Container Apps has no per-app path rules, so with HTTP-01 the custom domains are bound to the route configuration rather than to your app. It deploys in two steps — HTTP only first, HTTPS after the certificate exists — as described at the top of the template. In Terraform the route configuration is an `azapi_resource`, because the `azurerm` provider has no resource for it.

## Permissions

The roles are granted on the **whole vault**, the scope Microsoft recommends for Key Vault roles, and on the **whole zone**, which the DNS provider looks up before it writes the record. So:

- Point the templates at a Key Vault that holds only these certificates. In a shared vault the identity could read, overwrite and delete every other certificate and secret.
- `DNS Zone Contributor` lets the identity change any record in the zone. To keep it off your real zone, see [Least privilege](../README.md#least-privilege) in the main README; the templates do not set that up.

The identity you run the deployment with needs to create role assignments (Owner, User Access Administrator or Role Based Access Control Administrator) on the vault and the zone.

## After the first certificate

Add the Key Vault certificate to the environment and bind it, once; see [Bind the certificate in Container Apps](../README.md#bind-the-certificate-in-container-apps). The templates output the versionless URL to pass as `--akv-url` (`certificateSecretUrl` in Bicep, `certificate_secret_url` in Terraform).

## Status of these templates

None of them is deployed by CI, and none has been applied to a real subscription by this project yet. What has been checked:

- **Bicep**: `bicep build` and `bicep lint` (0.49) pass with no warnings, against the `2025-07-01` API of `Microsoft.App`.
- **Terraform**: `terraform fmt -check` and `terraform validate` pass with Terraform 1.14, `azurerm` 4.81 and `azapi` 2.14. `validate` checks every `azurerm` argument against the provider's schema; for the route configuration it only checks the resource type and API version, so the property names in its body were checked by hand against the [ARM reference](https://learn.microsoft.com/azure/templates/microsoft.app/2025-07-01/managedenvironments/httprouteconfigs).

Treat them as a starting point and review them against your own naming, networking and policy rules.

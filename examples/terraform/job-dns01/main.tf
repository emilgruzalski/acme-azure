# Wildcard (or any) certificate over DNS-01 as a scheduled Container Apps job.
#
# Creates a user-assigned identity, grants it what acme-az-aca needs on an
# existing Key Vault (RBAC permission model) and Azure DNS zone, and runs the
# image once a day with RUN_ONCE=true. Nothing runs between executions, and
# no ingress or public endpoint is involved.
#
#   terraform apply \
#     -var resource_group_name=<resource-group> -var environment_name=<env> \
#     -var key_vault_name=<vault> -var dns_zone_name=example.com \
#     -var 'domains=["*.example.com","example.com"]'
#
# It starts on the Let's Encrypt staging CA: check the job's logs, then apply
# again with acme_ca_url set to the production directory. The acme-ca tag on
# the certificate makes the next run replace the staging certificate.

locals {
  dns_zone_resource_group_name = coalesce(var.dns_zone_resource_group_name, var.resource_group_name)
}

data "azurerm_client_config" "current" {}

data "azurerm_resource_group" "this" {
  name = var.resource_group_name
}

data "azurerm_container_app_environment" "this" {
  name                = var.environment_name
  resource_group_name = var.resource_group_name
}

data "azurerm_key_vault" "this" {
  name                = var.key_vault_name
  resource_group_name = var.resource_group_name
}

data "azurerm_dns_zone" "this" {
  name                = var.dns_zone_name
  resource_group_name = local.dns_zone_resource_group_name
}

resource "azurerm_user_assigned_identity" "acme" {
  name                = "id-acme-az-aca"
  location            = data.azurerm_resource_group.this.location
  resource_group_name = data.azurerm_resource_group.this.name
}

resource "azurerm_role_assignment" "vault" {
  for_each = toset([
    "Key Vault Certificates Officer", # import and read the certificate
    "Key Vault Secrets Officer",      # persist the ACME account key
  ])

  scope                = data.azurerm_key_vault.this.id
  role_definition_name = each.key
  principal_id         = azurerm_user_assigned_identity.acme.principal_id
  principal_type       = "ServicePrincipal"
}

# Covers every record in the zone, not only _acme-challenge; the README's
# "Least privilege" section describes pointing it at a zone used only for
# challenges.
resource "azurerm_role_assignment" "dns" {
  scope                = data.azurerm_dns_zone.this.id
  role_definition_name = "DNS Zone Contributor"
  principal_id         = azurerm_user_assigned_identity.acme.principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_container_app_job" "acme" {
  name                         = "acme-az-aca"
  location                     = data.azurerm_resource_group.this.location
  resource_group_name          = data.azurerm_resource_group.this.name
  container_app_environment_id = data.azurerm_container_app_environment.this.id

  replica_timeout_in_seconds = 900
  # A failed run waits for the next schedule: re-running it at once would
  # only repeat the failed validation against the CA's limits.
  replica_retry_limit = 0

  schedule_trigger_config {
    cron_expression          = var.cron_expression
    parallelism              = 1
    replica_completion_count = 1
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.acme.id]
  }

  template {
    container {
      name   = "acme-az-aca"
      image  = var.image
      cpu    = 0.25
      memory = "0.5Gi"

      env {
        name  = "DOMAINS"
        value = join(",", var.domains)
      }
      env {
        name  = "CHALLENGE"
        value = "dns-01"
      }
      env {
        name  = "RUN_ONCE"
        value = "true"
      }
      env {
        name  = "ACME_CA_URL"
        value = var.acme_ca_url
      }
      env {
        name  = "AZURE_CERT_NAME"
        value = var.certificate_name
      }
      env {
        name  = "AZURE_KEYVAULT_URL"
        value = data.azurerm_key_vault.this.vault_uri
      }
      # Azure DNS, read by the DNS provider.
      env {
        name  = "AZURE_SUBSCRIPTION_ID"
        value = data.azurerm_client_config.current.subscription_id
      }
      env {
        name  = "AZURE_RESOURCE_GROUP"
        value = local.dns_zone_resource_group_name
      }
      env {
        name  = "AZURE_ZONE_NAME"
        value = var.dns_zone_name
      }
      # Which user-assigned identity DefaultAzureCredential uses.
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.acme.client_id
      }
    }
  }

  depends_on = [
    azurerm_role_assignment.vault,
    azurerm_role_assignment.dns,
  ]
}

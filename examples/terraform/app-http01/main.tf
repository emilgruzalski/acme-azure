# HTTP-01 with a long-running container and rule-based routing.
#
# Container Apps has no per-app path rules: sending only
# /.well-known/acme-challenge/* to acme-az-aca, and everything else to your
# app, takes an HTTP route configuration on the environment. The custom
# domains are then bound to that route configuration, not to the app.
#
# Two steps, because the certificate does not exist yet on the first run:
#
#   1. Apply with certificate_id unset. The domains are served over HTTP
#      only, Let's Encrypt validates through the route, and the certificate
#      lands in Key Vault.
#   2. Add the Key Vault certificate to the environment
#      (az containerapp env certificate upload --akv-url ...), then apply
#      again with certificate_id set to its resource ID to turn on HTTPS.
#
#   terraform apply \
#     -var resource_group_name=<resource-group> -var environment_name=<env> \
#     -var key_vault_name=<vault> -var app_name=<your-app> \
#     -var 'domains=["dev.example.com","prd.example.com"]'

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

resource "azurerm_container_app" "acme" {
  name                         = "acme-az-aca"
  resource_group_name          = data.azurerm_resource_group.this.name
  container_app_environment_id = data.azurerm_container_app_environment.this.id
  revision_mode                = "Single"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.acme.id]
  }

  # Reached through the route configuration below, so the app's own FQDN
  # stays internal. Only port 8080 (challenges) is exposed; /healthz and
  # /status on 8081 never leave the environment.
  ingress {
    external_enabled           = false
    target_port                = 8080
    allow_insecure_connections = true

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    # HTTP-01 tokens live in memory: exactly one replica.
    min_replicas = 1
    max_replicas = 1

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
      # Which user-assigned identity DefaultAzureCredential uses.
      env {
        name  = "AZURE_CLIENT_ID"
        value = azurerm_user_assigned_identity.acme.client_id
      }

      liveness_probe {
        transport = "HTTP"
        port      = 8081
        path      = "/healthz"
      }
    }
  }

  depends_on = [azurerm_role_assignment.vault]
}

resource "azapi_resource" "routes" {
  type      = "Microsoft.App/managedEnvironments/httpRouteConfigs@2025-07-01"
  parent_id = data.azurerm_container_app_environment.this.id
  name      = "acmeroutes"

  # certificateId is null until the certificate exists: leave it out then.
  ignore_null_property = true

  body = {
    properties = {
      customDomains = [
        for domain in var.domains : {
          name          = domain
          bindingType   = var.certificate_id == null ? "Disabled" : "SniEnabled"
          certificateId = var.certificate_id
        }
      ]
      rules = [
        {
          description = "ACME HTTP-01 challenges"
          routes = [
            { match = { pathSeparatedPrefix = "/.well-known/acme-challenge" } },
          ]
          targets = [
            { containerApp = azurerm_container_app.acme.name },
          ]
        },
        {
          description = "Everything else"
          routes = [
            { match = { prefix = "/" } },
          ]
          targets = [
            { containerApp = var.app_name },
          ]
        },
      ]
    }
  }
}

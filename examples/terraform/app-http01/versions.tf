terraform {
  required_version = ">= 1.9"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
    # HTTP route configurations have no azurerm resource.
    azapi = {
      source  = "azure/azapi"
      version = "~> 2.0"
    }
  }
}

# The subscription comes from ARM_SUBSCRIPTION_ID (or `az login` plus
# subscription_id here).
provider "azurerm" {
  features {}
}

provider "azapi" {}

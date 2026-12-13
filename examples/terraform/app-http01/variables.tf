variable "resource_group_name" {
  description = "Resource group of the Container Apps environment and the Key Vault; the identity and the container app are created here."
  type        = string
}

variable "environment_name" {
  description = "Existing Container Apps environment."
  type        = string
}

variable "key_vault_name" {
  description = "Existing Key Vault using the Azure RBAC permission model. The roles granted here cover the whole vault: use one that holds only these certificates."
  type        = string
}

variable "app_name" {
  description = "Existing container app, in the same environment, that serves the domains."
  type        = string
}

variable "domains" {
  description = "Domains for the certificate; each must already resolve to the environment."
  type        = list(string)
}

variable "certificate_id" {
  description = "Resource ID of the environment certificate imported from Key Vault. Leave null on the first apply."
  type        = string
  default     = null
}

variable "certificate_name" {
  description = "Certificate name in Key Vault."
  type        = string
  default     = "acme-cert"
}

variable "acme_ca_url" {
  description = "ACME directory. Staging by default; switch to https://acme-v02.api.letsencrypt.org/directory once issuance works."
  type        = string
  default     = "https://acme-staging-v02.api.letsencrypt.org/directory"
}

variable "image" {
  description = "Image to run. Pin a version; the 2.x images listen on 8080/8081."
  type        = string
  default     = "ghcr.io/emilgruzalski/acme-az-aca:2.0"
}

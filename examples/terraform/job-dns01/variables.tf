variable "resource_group_name" {
  description = "Resource group of the Container Apps environment and the Key Vault; the identity and the job are created here."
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

variable "dns_zone_name" {
  description = "Existing Azure DNS zone holding the domains, e.g. example.com."
  type        = string
}

variable "dns_zone_resource_group_name" {
  description = "Resource group of the DNS zone. Defaults to resource_group_name."
  type        = string
  default     = null
}

variable "domains" {
  description = "Domains for the certificate, e.g. [\"*.example.com\", \"example.com\"]."
  type        = list(string)
}

variable "certificate_name" {
  description = "Certificate name in Key Vault."
  type        = string
  default     = "acme-cert"
}

variable "acme_ca_url" {
  description = "ACME directory. Staging by default; switch to https://acme-v02.api.letsencrypt.org/directory once a run succeeds."
  type        = string
  default     = "https://acme-staging-v02.api.letsencrypt.org/directory"
}

variable "cron_expression" {
  description = "Daily schedule in UTC. Keep an odd minute, away from the top of the hour."
  type        = string
  default     = "17 3 * * *"
}

variable "image" {
  description = "Image to run. Pin a version; the 2.x images listen on 8080/8081 and support DNS-01."
  type        = string
  default     = "ghcr.io/emilgruzalski/acme-az-aca:2.0"
}

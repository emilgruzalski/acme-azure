output "identity_principal_id" {
  description = "Principal ID of the identity the container app runs as."
  value       = azurerm_user_assigned_identity.acme.principal_id
}

output "certificate_secret_url" {
  description = "Versionless URL of the certificate, to pass as --akv-url when adding it to the environment."
  value       = "${data.azurerm_key_vault.this.vault_uri}secrets/${var.certificate_name}"
}

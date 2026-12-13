// Wildcard (or any) certificate over DNS-01 as a scheduled Container Apps job.
//
// Creates a user-assigned identity, grants it what acme-az-aca needs on an
// existing Key Vault (RBAC permission model) and Azure DNS zone, and runs the
// image once a day with RUN_ONCE=true. Nothing runs between executions, and
// no ingress or public endpoint is involved.
//
//   az deployment group create -g <resource-group> -f main.bicep \
//     -p environmentName=<env> keyVaultName=<vault> dnsZoneName=example.com \
//        domains='*.example.com,example.com'
//
// It starts on the Let's Encrypt staging CA: check the job's logs, then
// redeploy with acmeCaUrl set to the production directory. The acme-ca tag
// on the certificate makes the next run replace the staging certificate.

@description('Existing Container Apps environment, in this resource group.')
param environmentName string

@description('Existing Key Vault using the Azure RBAC permission model, in this resource group. The roles below cover the whole vault: use one that holds only these certificates.')
param keyVaultName string

@description('Existing Azure DNS zone holding the domains, e.g. example.com.')
param dnsZoneName string

@description('Resource group of the DNS zone.')
param dnsZoneResourceGroup string = resourceGroup().name

@description('Comma-separated domains for the certificate, e.g. *.example.com,example.com.')
param domains string

@description('Certificate name in Key Vault.')
param certificateName string = 'acme-cert'

@description('ACME directory. Staging by default; switch to https://acme-v02.api.letsencrypt.org/directory once a run succeeds.')
param acmeCaUrl string = 'https://acme-staging-v02.api.letsencrypt.org/directory'

@description('Daily schedule in UTC. Keep an odd minute, away from the top of the hour.')
param cronExpression string = '17 3 * * *'

@description('Image to run. Pin a version; the 2.x images listen on 8080/8081 and support DNS-01.')
param image string = 'ghcr.io/emilgruzalski/acme-az-aca:2.0'

param location string = resourceGroup().location

// Built-in role definition IDs.
var keyVaultRoles = {
  certificatesOfficer: 'a4417e6f-fecd-4de8-b567-7b0420556985' // import and read the certificate
  secretsOfficer: 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7' // persist the ACME account key
}

resource environment 'Microsoft.App/managedEnvironments@2025-07-01' existing = {
  name: environmentName
}

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: keyVaultName
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-acme-az-aca'
  location: location
}

resource vaultAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for role in items(keyVaultRoles): {
    scope: vault
    name: guid(vault.id, identity.id, role.value)
    properties: {
      principalId: identity.properties.principalId
      principalType: 'ServicePrincipal'
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role.value)
    }
  }
]

// The zone may live in another resource group, hence the module.
module zoneAccess 'dns-role.bicep' = {
  name: 'acme-az-aca-dns-role'
  scope: resourceGroup(dnsZoneResourceGroup)
  params: {
    dnsZoneName: dnsZoneName
    principalId: identity.properties.principalId
  }
}

resource job 'Microsoft.App/jobs@2025-07-01' = {
  name: 'acme-az-aca'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    environmentId: environment.id
    configuration: {
      triggerType: 'Schedule'
      replicaTimeout: 900
      // A failed run waits for the next schedule: re-running it at once
      // would only repeat the failed validation against the CA's limits.
      replicaRetryLimit: 0
      scheduleTriggerConfig: {
        cronExpression: cronExpression
        parallelism: 1
        replicaCompletionCount: 1
      }
    }
    template: {
      containers: [
        {
          name: 'acme-az-aca'
          image: image
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          env: [
            { name: 'DOMAINS', value: domains }
            { name: 'CHALLENGE', value: 'dns-01' }
            { name: 'RUN_ONCE', value: 'true' }
            { name: 'ACME_CA_URL', value: acmeCaUrl }
            { name: 'AZURE_CERT_NAME', value: certificateName }
            { name: 'AZURE_KEYVAULT_URL', value: vault.properties.vaultUri }
            // Azure DNS, read by the DNS provider.
            { name: 'AZURE_SUBSCRIPTION_ID', value: subscription().subscriptionId }
            { name: 'AZURE_RESOURCE_GROUP', value: dnsZoneResourceGroup }
            { name: 'AZURE_ZONE_NAME', value: dnsZoneName }
            // Which user-assigned identity DefaultAzureCredential uses.
            { name: 'AZURE_CLIENT_ID', value: identity.properties.clientId }
          ]
        }
      ]
    }
  }
  dependsOn: [
    vaultAccess
    zoneAccess
  ]
}

output identityPrincipalId string = identity.properties.principalId
output certificateSecretUrl string = '${vault.properties.vaultUri}secrets/${certificateName}'

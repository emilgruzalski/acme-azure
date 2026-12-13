// HTTP-01 with a long-running container and rule-based routing.
//
// Container Apps has no per-app path rules: sending only
// /.well-known/acme-challenge/* to acme-az-aca, and everything else to your
// app, takes an HTTP route configuration on the environment. The custom
// domains are then bound to that route configuration, not to the app.
//
// Two steps, because the certificate does not exist yet on the first run:
//
//   1. Deploy with certificateId empty. The domains are served over HTTP
//      only, Let's Encrypt validates through the route, and the certificate
//      lands in Key Vault.
//   2. Add the Key Vault certificate to the environment
//      (az containerapp env certificate upload --akv-url ...), then redeploy
//      with certificateId set to its resource ID to turn on HTTPS.
//
//   az deployment group create -g <resource-group> -f main.bicep \
//     -p environmentName=<env> keyVaultName=<vault> appName=<your-app> \
//        domains='["dev.example.com","prd.example.com"]'

@description('Existing Container Apps environment, in this resource group.')
param environmentName string

@description('Existing Key Vault using the Azure RBAC permission model, in this resource group. The roles below cover the whole vault: use one that holds only these certificates.')
param keyVaultName string

@description('Existing container app that serves the domains.')
param appName string

@description('Domains for the certificate; each must already resolve to the environment.')
param domains string[]

@description('Resource ID of the environment certificate imported from Key Vault. Empty on the first deployment.')
param certificateId string = ''

@description('Certificate name in Key Vault.')
param certificateName string = 'acme-cert'

@description('ACME directory. Staging by default; switch to https://acme-v02.api.letsencrypt.org/directory once issuance works.')
param acmeCaUrl string = 'https://acme-staging-v02.api.letsencrypt.org/directory'

@description('Image to run. Pin a version; the 2.x images listen on 8080/8081.')
param image string = 'ghcr.io/emilgruzalski/acme-az-aca:2.0'

param location string = resourceGroup().location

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

resource acme 'Microsoft.App/containerApps@2025-07-01' = {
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
      // Reached through the route configuration below, so the app's own
      // FQDN stays internal. Only port 8080 (challenges) is exposed;
      // /healthz and /status on 8081 never leave the environment.
      ingress: {
        external: false
        targetPort: 8080
        allowInsecure: true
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
            { name: 'DOMAINS', value: join(domains, ',') }
            { name: 'ACME_CA_URL', value: acmeCaUrl }
            { name: 'AZURE_CERT_NAME', value: certificateName }
            { name: 'AZURE_KEYVAULT_URL', value: vault.properties.vaultUri }
            { name: 'AZURE_CLIENT_ID', value: identity.properties.clientId }
          ]
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz'
                port: 8081
              }
            }
          ]
        }
      ]
      // HTTP-01 tokens live in memory: exactly one replica.
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
    }
  }
  dependsOn: [
    vaultAccess
  ]
}

resource routes 'Microsoft.App/managedEnvironments/httpRouteConfigs@2025-07-01' = {
  parent: environment
  name: 'acmeroutes'
  properties: {
    customDomains: [
      for domain in domains: {
        name: domain
        bindingType: empty(certificateId) ? 'Disabled' : 'SniEnabled'
        certificateId: empty(certificateId) ? null : certificateId
      }
    ]
    rules: [
      {
        description: 'ACME HTTP-01 challenges'
        routes: [
          {
            match: {
              pathSeparatedPrefix: '/.well-known/acme-challenge'
            }
          }
        ]
        targets: [
          {
            containerApp: acme.name
          }
        ]
      }
      {
        description: 'Everything else'
        routes: [
          {
            match: {
              prefix: '/'
            }
          }
        ]
        targets: [
          {
            containerApp: appName
          }
        ]
      }
    ]
  }
}

output certificateSecretUrl string = '${vault.properties.vaultUri}secrets/${certificateName}'

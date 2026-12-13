// DNS Zone Contributor on one zone, for the identity that writes the
// _acme-challenge TXT records. Deployed into the zone's resource group.
// The role covers every record in the zone; the README's "Least privilege"
// section describes pointing it at a zone used only for challenges.

param dnsZoneName string
param principalId string

var dnsZoneContributor = 'befefa01-2a29-4197-83a8-272ff33ce314'

resource zone 'Microsoft.Network/dnsZones@2018-05-01' existing = {
  name: dnsZoneName
}

resource access 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: zone
  name: guid(zone.id, principalId, dnsZoneContributor)
  properties: {
    principalId: principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', dnsZoneContributor)
  }
}

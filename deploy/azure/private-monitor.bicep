// Optional. A private way from Brigalow's network to Azure Monitor. sentinel.bicep adds the data collection endpoint to this scope.
// It changes how everything that uses these DNS zones reaches Azure Monitor, so they're only linked to Brigalow's own network.
param location string
param name string
param networkId string
param subnetId string
param workspaceId string
param tags object

// Microsoft lists two more zones, for agents on virtual machines. Brigalow has none.
var zoneNames = ['privatelink.monitor.azure.com', 'privatelink.oms.opinsights.azure.com', 'privatelink.ods.opinsights.azure.com']

resource scope 'Microsoft.Insights/privateLinkScopes@2023-06-01-preview' = {
  name: '${name}-monitor'
  location: 'global'
  tags: tags
  // 'Open' lets this network reach other people's workspaces too, as it can today. 'PrivateOnly' would cut them off.
  properties: { accessModeSettings: { ingestionAccessMode: 'Open', queryAccessMode: 'Open' } }
  resource workspace 'scopedResources' = {
    name: 'workspace'
    properties: { linkedResourceId: workspaceId }
  }
}
resource zones 'Microsoft.Network/privateDnsZones@2020-06-01' = [for zone in zoneNames: {
  name: zone
  location: 'global'
  tags: tags
}]
resource links 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = [for (zone, i) in zoneNames: {
  parent: zones[i]
  name: 'net'
  location: 'global'
  properties: { registrationEnabled: false, virtualNetwork: { id: networkId } }
}]
resource endpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: '${name}-monitor-link'
  location: location
  tags: tags
  properties: {
    subnet: { id: subnetId }
    customNetworkInterfaceName: '${name}-monitor-link-nic'
    privateLinkServiceConnections: [{ name: 'monitor', properties: { privateLinkServiceId: scope.id, groupIds: ['azuremonitor'] } }]
  }
  resource records 'privateDnsZoneGroups' = {
    name: 'default'
    properties: { privateDnsZoneConfigs: [for (zone, i) in zoneNames: { name: replace(zone, '.', '-'), properties: { privateDnsZoneId: zones[i].id } }] }
  }
  dependsOn: [scope::workspace]
}
output scopeName string = scope.name

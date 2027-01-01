// Optional. A second registry that nothing outside Brigalow's network can reach. The website and the database jobs fetch
// their images from here. Images are still built in the first registry, and the sandbox is still fetched from there:
// Azure Container Instances can only use a closed registry with a managed identity, and a sandbox mustn't have one.
param location string
param name string
param registryName string
param networkId string
param subnetId string
@description('Principal IDs of the managed identities that may fetch images.')
param readers array
param tags object

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: registryName
  location: location
  tags: tags
  // Only this size can have a private endpoint.
  sku: { name: 'Premium' }
  properties: {
    adminUserEnabled: false
    publicNetworkAccess: 'Disabled'
    // deploy.py copies images in with 'az acr import', which Azure does itself. Without this, it's refused.
    networkRuleBypassOptions: 'AzureServices'
  }
}
// AcrPull.
resource pull 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for reader in readers: {
  name: guid(registry.id, reader, 'pull')
  scope: registry
  properties: {
    principalId: reader
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
  }
}]
resource zone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.azurecr.io'
  location: 'global'
  tags: tags
  resource link 'virtualNetworkLinks' = {
    name: 'net'
    location: 'global'
    properties: { registrationEnabled: false, virtualNetwork: { id: networkId } }
  }
}
resource endpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: '${name}-acr-link'
  location: location
  tags: tags
  properties: {
    subnet: { id: subnetId }
    customNetworkInterfaceName: '${name}-acr-link-nic'
    privateLinkServiceConnections: [{ name: 'registry', properties: { privateLinkServiceId: registry.id, groupIds: ['registry'] } }]
  }
  // Adds both names: the registry's own, and the one that hands out the images' contents.
  resource records 'privateDnsZoneGroups' = {
    name: 'default'
    properties: { privateDnsZoneConfigs: [{ name: 'registry', properties: { privateDnsZoneId: zone.id } }] }
  }
}
output name string = registry.name
output server string = registry.properties.loginServer

// Everything Brigalow runs on. Every resource is regional and Australian by construction.
// deploy.py --stage azure runs this, and makes the passwords. They go straight into Key Vault.
targetScope = 'resourceGroup'

@description('Only Australian regions with Container Apps, Key Vault Premium and Container Instances.')
@allowed(['australiaeast', 'australiasoutheast'])
param location string = 'australiaeast'
@description('Short lowercase name used as a prefix.')
@minLength(3)
@maxLength(11)
param name string = 'brigalow'
@description('A new password for the database owner. The server and the vault change together.')
@secure()
param databaseOwnerPassword string
@description('How long a deleted vault, key or secret can be recovered. Azure fixes this when the vault is made.')
@minValue(7)
@maxValue(90)
param vaultRecoveryDays int = 90
@description('Only reachable from your own network, never from the internet. Azure fixes this when the environment is made.')
param internalOnly bool = false
@description('Brigalow\'s own network. It needs a /16 that nothing it will be connected to uses.')
param networkRange string = '10.60.0.0/16'

// Everything from here to the next gap is optional and off. deploy.py remembers which ones a site has chosen.
@description('A second registry, closed to the internet, for the website and the database jobs.')
param privateRegistry bool = false
@description('A private way to Azure Monitor. The workspace then refuses logs sent to it from outside. Questions still work from anywhere, with a role.')
param privateMonitor bool = false
@description('For a site that has turned that off. Leaving the setting out might leave the workspace closed.')
param reopenMonitor bool = false
@description('The private address of a firewall on a connected network. Everything the website sends out then goes there.')
param firewallAddress string = ''
@description('The ID of a route table that somebody else put on the website\'s subnet, so that this leaves it there.')
param otherRouteTable string = ''
@description('Keeps a second copy of the database in another data centre. Needs a General Purpose size, and Australia East.')
param zoneRedundantDatabase bool = false
param databaseSize string = 'Standard_B1ms'
@allowed(['Burstable', 'GeneralPurpose', 'MemoryOptimized'])
param databaseTier string = 'Burstable'
@description('In GB. Azure can make it bigger and never smaller.')
@minValue(32)
param databaseStorageGB int = 32

var suffix = substring(uniqueString(subscription().id, resourceGroup().id), 0, 6)
var tags = { app: 'brigalow', purpose: 'signing-test' }
var roles = {
  acrPull: '7f951dda-4ed3-4680-a7ca-43fe172d538d'
  containerInstances: '5d977122-f97e-4b4d-a52f-6b43003ddb4d'
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-id'
  location: location
  tags: tags
}
// Database set-up jobs run as this one. The website can't use it, so it can never read the owner's password.
resource setup 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-setup-id'
  location: location
  tags: tags
}

// The sandbox subnet has no NAT, no outbound rule and no route to the app subnet or database.
resource sandboxRules 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${name}-sandbox-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'scan-from-app'
        properties: {
          priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp'
          sourceAddressPrefix: cidrSubnet(networkRange, 23, 0), sourcePortRange: '*'
          destinationAddressPrefix: cidrSubnet(networkRange, 24, 2), destinationPortRange: '8088'
        }
      }
      {
        name: 'deny-all-in'
        properties: {
          priority: 4000, direction: 'Inbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
      // 'Deny everything' doesn't cover Azure's own DNS, metadata and licensing services. They have to be named.
      {
        name: 'deny-azure-dns'
        properties: {
          priority: 101, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: 'AzurePlatformDNS', destinationPortRange: '*'
        }
      }
      {
        name: 'deny-azure-metadata'
        properties: {
          priority: 102, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: 'AzurePlatformIMDS', destinationPortRange: '*'
        }
      }
      {
        name: 'deny-azure-licensing'
        properties: {
          priority: 103, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: 'AzurePlatformLKM', destinationPortRange: '*'
        }
      }
      {
        name: 'deny-all-out'
        properties: {
          priority: 100, direction: 'Outbound', access: 'Deny', protocol: '*'
          sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '*', destinationPortRange: '*'
        }
      }
    ]
  }
}
// The sandbox can't send anything out, and Microsoft doesn't support this on a database's subnet. So it's only for the website's.
resource routes 'Microsoft.Network/routeTables@2024-05-01' = if (!empty(firewallAddress)) {
  name: '${name}-routes'
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: true
    routes: [{ name: 'out-through-the-firewall', properties: { addressPrefix: '0.0.0.0/0', nextHopType: 'VirtualAppliance', nextHopIpAddress: firewallAddress } }]
  }
}
resource network 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${name}-net'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [networkRange] }
    subnets: [
      {
        name: 'app'
        properties: {
          addressPrefix: cidrSubnet(networkRange, 23, 0)
          delegations: [{ name: 'apps', properties: { serviceName: 'Microsoft.App/environments' } }]
          ...(!empty(firewallAddress) ? { routeTable: { id: routes.id } } : !empty(otherRouteTable) ? { routeTable: { id: otherRouteTable } } : {})
        }
      }
      {
        name: 'sandbox'
        properties: {
          addressPrefix: cidrSubnet(networkRange, 24, 2)
          defaultOutboundAccess: false
          networkSecurityGroup: { id: sandboxRules.id }
          delegations: [{ name: 'aci', properties: { serviceName: 'Microsoft.ContainerInstance/containerGroups' } }]
        }
      }
      {
        name: 'database'
        properties: {
          addressPrefix: cidrSubnet(networkRange, 28, 48)
          delegations: [{ name: 'pg', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } }]
          // Azure adds this for the server's own backups. Naming it here stops a later run removing it.
          serviceEndpoints: [{ service: 'Microsoft.Storage', locations: ['australiaeast', 'australiasoutheast'] }]
        }
      }
      {
        name: 'private'
        properties: { addressPrefix: cidrSubnet(networkRange, 27, 32), defaultOutboundAccess: false }
      }
    ]
  }
  resource app 'subnets' existing = { name: 'app' }
  resource sandbox 'subnets' existing = { name: 'sandbox' }
  resource database 'subnets' existing = { name: 'database' }
  resource private 'subnets' existing = { name: 'private' }
}
// Lets the app place sandboxes in this one subnet and nothing else on the network.
resource joinRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'brigalow-sandbox-join')
  properties: {
    roleName: 'Brigalow sandbox subnet join (${suffix})'
    description: 'Join containers to the Brigalow sandbox subnet.'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: ['Microsoft.Network/virtualNetworks/subnets/read', 'Microsoft.Network/virtualNetworks/subnets/join/action'] }]
  }
}
resource joinAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(network::sandbox.id, identity.id, 'join')
  scope: network::sandbox
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: joinRole.id }
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: '${name}${suffix}'
  location: location
  tags: tags
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: false }
}
resource pull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, identity.id, roles.acrPull)
  scope: registry
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.acrPull) }
}
resource setupPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, setup.id, roles.acrPull)
  scope: registry
  properties: { principalId: setup.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.acrPull) }
}
module closedRegistry 'private-registry.bicep' = if (privateRegistry) {
  name: 'brigalow-private-registry'
  params: {
    location: location
    name: name
    registryName: '${name}${suffix}private'
    networkId: network.id
    subnetId: network::private.id
    readers: [identity.properties.principalId, setup.properties.principalId]
    tags: tags
  }
}

// Holds the signing keys and every password. Only Brigalow's own network can reach it. Nobody is given a
// role that opens it: keys and passwords are put in through Azure Resource Manager, which can't read them back.
resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: '${name}-kv-${suffix}'
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'premium' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: vaultRecoveryDays
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
    // Resource Manager needs the bypass to make a key. It still needs a role, like anyone else.
    networkAcls: { defaultAction: 'Deny', bypass: 'AzureServices' }
  }
}
resource vaultDns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
  tags: tags
  resource link 'virtualNetworkLinks' = {
    name: 'net'
    location: 'global'
    properties: { registrationEnabled: false, virtualNetwork: { id: network.id } }
  }
}
resource vaultEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: '${name}-kv-link'
  location: location
  tags: tags
  properties: {
    subnet: { id: network::private.id }
    customNetworkInterfaceName: '${name}-kv-link-nic'
    privateLinkServiceConnections: [{ name: 'vault', properties: { privateLinkServiceId: vault.id, groupIds: ['vault'] } }]
  }
  resource records 'privateDnsZoneGroups' = {
    name: 'default'
    properties: { privateDnsZoneConfigs: [{ name: 'vault', properties: { privateDnsZoneId: vaultDns.id } }] }
  }
}
// Every signature, every password read and every refusal, with who and from where.
resource vaultLog 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'audit'
  scope: vault
  properties: {
    workspaceId: logs.id
    logAnalyticsDestinationType: 'Dedicated'
    logs: [{ categoryGroup: 'audit', enabled: true }]
  }
}
module ownerPassword 'secret.bicep' = {
  name: 'brigalow-db-owner-password'
  params: {
    vaultName: vault.name
    secretName: 'db-owner-password'
    value: databaseOwnerPassword
    about: 'Brigalow database owner. Set-up jobs only'
    readers: [setup.properties.principalId]
  }
}
// Azure's own Key Vault Crypto User role can also change keys and back them up. Signing needs neither.
resource signRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'brigalow-sign')
  properties: {
    roleName: 'Brigalow signing (${suffix})'
    description: 'Read and sign with Brigalow keys. Nothing else.'
    assignableScopes: [resourceGroup().id]
    permissions: [{ actions: [], dataActions: ['Microsoft.KeyVault/vaults/keys/read', 'Microsoft.KeyVault/vaults/keys/sign/action'] }]
  }
}
resource signer 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, identity.id, 'brigalow-sign')
  scope: vault
  properties: { principalId: identity.properties.principalId, principalType: 'ServicePrincipal', roleDefinitionId: signRole.id }
}
resource dns 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: '${name}-${suffix}.private.postgres.database.azure.com'
  location: 'global'
  tags: tags
  resource link 'virtualNetworkLinks' = {
    name: 'net'
    location: 'global'
    properties: { registrationEnabled: false, virtualNetwork: { id: network.id } }
  }
}
resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: '${name}-pg-${suffix}'
  location: location
  tags: tags
  sku: { name: databaseSize, tier: databaseTier }
  properties: {
    version: '16'
    administratorLogin: 'brigalow_owner'
    administratorLoginPassword: databaseOwnerPassword
    storage: { storageSizeGB: databaseStorageGB }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    network: { delegatedSubnetResourceId: network::database.id, privateDnsZoneArmResourceId: dns.id }
    ...(zoneRedundantDatabase ? { highAvailability: { mode: 'ZoneRedundant' } } : {})
  }
  dependsOn: [dns::link]
  resource db 'databases' = { name: 'brigalow' }
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs'
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    workspaceCapping: { dailyQuotaGb: 1 }
    // No shared key works here, so only an Azure identity with a role can write to it.
    features: { disableLocalAuth: true }
    ...(privateMonitor || reopenMonitor ? { publicNetworkAccessForIngestion: privateMonitor ? 'Disabled' : 'Enabled', publicNetworkAccessForQuery: 'Enabled' } : {})
  }
}
module monitorLink 'private-monitor.bicep' = if (privateMonitor) {
  name: 'brigalow-private-monitor'
  params: { location: location, name: name, networkId: network.id, subnetId: network::private.id, workspaceId: logs.id, tags: tags }
}
resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${name}-env'
  location: location
  tags: tags
  properties: {
    vnetConfiguration: { infrastructureSubnetId: network::app.id, internal: internalOnly }
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
    // Azure Monitor passes the logs on (below). The 'log-analytics' choice would need the workspace's shared key.
    appLogsConfiguration: { destination: 'azure-monitor' }
  }
}
module privateName 'private-name.bicep' = if (internalOnly) {
  name: 'brigalow-private-name'
  params: { domain: environment.properties.defaultDomain, address: environment.properties.staticIp, networkId: network.id, tags: tags }
}
resource environmentLog 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'logs'
  scope: environment
  properties: {
    workspaceId: logs.id
    // Not 'allLogs': that adds a log of every web address opened, and a sign-in address holds a one-time code.
    logs: [for category in ['ContainerAppConsoleLogs', 'ContainerAppSystemLogs']: { category: category, enabled: true }]
  }
}

output registryName string = registry.name
output registryServer string = registry.properties.loginServer
output vaultName string = vault.name
output vaultUrl string = vault.properties.vaultUri
output identityId string = identity.id
output identityClientId string = identity.properties.clientId
output identityPrincipalId string = identity.properties.principalId
output setupPrincipalId string = setup.properties.principalId
output environmentName string = environment.name
output domain string = environment.properties.defaultDomain
output siteAddress string = environment.properties.staticIp
output networkId string = network.id
output databaseHost string = postgres.properties.fullyQualifiedDomainName
output sandboxSubnetId string = network::sandbox.id
output workspaceName string = logs.name
output containerInstancesRole string = roles.containerInstances
// Empty unless the site has chosen them.
output privateRegistryName string = closedRegistry.?outputs.name ?? ''
output privateRegistryServer string = closedRegistry.?outputs.server ?? ''
output monitorScope string = monitorLink.?outputs.scopeName ?? ''

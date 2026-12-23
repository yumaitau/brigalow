// Brigalow test deployment. Every resource is regional and Australian by construction.
targetScope = 'resourceGroup'

@description('Only Australian regions with Container Apps, Key Vault Premium and Container Instances.')
@allowed(['australiaeast', 'australiasoutheast'])
param location string = 'australiaeast'
@description('Short lowercase name used as a prefix.')
@minLength(3)
@maxLength(11)
param name string = 'brigalow'
@description('Object ID of the operator who creates and manages keys.')
param operatorObjectId string
@secure()
param databasePassword string

var suffix = substring(uniqueString(subscription().id, resourceGroup().id), 0, 6)
var tags = { app: 'brigalow', purpose: 'signing-test' }
var roles = {
  acrPull: '7f951dda-4ed3-4680-a7ca-43fe172d538d'
  cryptoOfficer: '14b46e9e-c2b7-41b4-b07b-48a6ebf60603'
  containerInstances: '5d977122-f97e-4b4d-a52f-6b43003ddb4d'
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-id'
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
          sourceAddressPrefix: '10.60.0.0/23', sourcePortRange: '*'
          destinationAddressPrefix: '10.60.2.0/24', destinationPortRange: '8088'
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
resource network 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${name}-net'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.60.0.0/16'] }
    subnets: [
      {
        name: 'app'
        properties: {
          addressPrefix: '10.60.0.0/23'
          delegations: [{ name: 'apps', properties: { serviceName: 'Microsoft.App/environments' } }]
        }
      }
      {
        name: 'sandbox'
        properties: {
          addressPrefix: '10.60.2.0/24'
          defaultOutboundAccess: false
          networkSecurityGroup: { id: sandboxRules.id }
          delegations: [{ name: 'aci', properties: { serviceName: 'Microsoft.ContainerInstance/containerGroups' } }]
        }
      }
      {
        name: 'database'
        properties: {
          addressPrefix: '10.60.3.0/28'
          delegations: [{ name: 'pg', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } }]
        }
      }
    ]
  }
  resource app 'subnets' existing = { name: 'app' }
  resource sandbox 'subnets' existing = { name: 'sandbox' }
  resource database 'subnets' existing = { name: 'database' }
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

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: '${name}-kv-${suffix}'
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'premium' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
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
resource keyOperator 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, operatorObjectId, roles.cryptoOfficer)
  scope: vault
  properties: { principalId: operatorObjectId, principalType: 'User', roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.cryptoOfficer) }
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
  sku: { name: 'Standard_B1ms', tier: 'Burstable' }
  properties: {
    version: '16'
    administratorLogin: 'brigalow_owner'
    administratorLoginPassword: databasePassword
    storage: { storageSizeGB: 32 }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    network: { delegatedSubnetResourceId: network::database.id, privateDnsZoneArmResourceId: dns.id }
  }
  dependsOn: [dns::link]
  resource db 'databases' = { name: 'brigalow' }
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs'
  location: location
  tags: tags
  properties: { sku: { name: 'PerGB2018' }, retentionInDays: 30, workspaceCapping: { dailyQuotaGb: 1 } }
}
resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${name}-env'
  location: location
  tags: tags
  properties: {
    vnetConfiguration: { infrastructureSubnetId: network::app.id, internal: false }
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: { customerId: logs.properties.customerId, sharedKey: logs.listKeys().primarySharedKey }
    }
  }
}

output registryName string = registry.name
output registryServer string = registry.properties.loginServer
output vaultName string = vault.name
output vaultUrl string = vault.properties.vaultUri
output identityId string = identity.id
output identityClientId string = identity.properties.clientId
output identityPrincipalId string = identity.properties.principalId
output environmentName string = environment.name
output domain string = environment.properties.defaultDomain
output databaseHost string = postgres.properties.fullyQualifiedDomainName
output sandboxSubnetId string = network::sandbox.id
output containerInstancesRole string = roles.containerInstances

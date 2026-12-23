// The Brigalow app itself. Deploy after main.bicep, key creation and database setup.
targetScope = 'resourceGroup'
@allowed(['australiaeast', 'australiasoutheast'])
param location string = 'australiaeast'
param name string = 'brigalow'
param image string
param registryServer string
@description('CIDR ranges allowed to reach the portal. Empty means no public access.')
param allowedAddresses array
@secure()
param config string
@secure()
param identityConfig string
@description('Public certificates to mount next to the configuration, as { name, value } PEM pairs.')
param certificates array
@secure()
param databasePassword string
@secure()
param sandboxRegistryPassword string

var certificateSecrets = [for c in certificates: { name: c.name, value: c.value }]
var certificateFiles = [for c in certificates: { secretRef: c.name, path: '${c.name}.pem' }]

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: '${name}-id' }
resource environment 'Microsoft.App/managedEnvironments@2024-03-01' existing = { name: '${name}-env' }

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: name
  location: location
  tags: { app: 'brigalow', purpose: 'signing-test' }
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identity.id}': {} } }
  properties: {
    managedEnvironmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: !empty(allowedAddresses)
        targetPort: 8080
        transport: 'http'
        allowInsecure: false
        ipSecurityRestrictions: [for (range, i) in allowedAddresses: { name: 'allowed-${i}', action: 'Allow', ipAddressRange: range }]
      }
      registries: [{ server: registryServer, identity: identity.id }]
      secrets: concat([
        { name: 'config', value: config }
        { name: 'identity', value: identityConfig }
        { name: 'db-password', value: databasePassword }
        { name: 'sandbox-registry', value: sandboxRegistryPassword }
      ], certificateSecrets)
    }
    template: {
      // Sign-in state and scan workers are process-local: never run more than one.
      scale: { minReplicas: 1, maxReplicas: 1 }
      volumes: [{
        name: 'config'
        storageType: 'Secret'
        secrets: concat([
          { secretRef: 'config', path: 'config.toml' }
          { secretRef: 'identity', path: 'identity.json' }
        ], certificateFiles)
      }]
      containers: [{
        name: 'brigalow'
        image: image
        resources: { cpu: json('0.5'), memory: '1Gi' }
        env: [
          { name: 'BRIGALOW_CONFIG', value: '/run/brigalow/config.toml' }
          { name: 'BRIGALOW_IDENTITY_FILE', value: '/run/brigalow/identity.json' }
          { name: 'BRIGALOW_DB_PASSWORD', secretRef: 'db-password' }
          { name: 'BRIGALOW_SANDBOX_REGISTRY_PASSWORD', secretRef: 'sandbox-registry' }
          // Azure doesn't restart the app when only stored files change. A new value here does.
          { name: 'SETTINGS_FINGERPRINT', value: uniqueString(config, identityConfig, string(certificates)) }
        ]
        volumeMounts: [{ volumeName: 'config', mountPath: '/run/brigalow' }]
        probes: [
          { type: 'Liveness', httpGet: { path: '/livez', port: 8080 }, periodSeconds: 30, timeoutSeconds: 5 }
          { type: 'Readiness', httpGet: { path: '/healthz', port: 8080 }, periodSeconds: 15, timeoutSeconds: 8 }
        ]
      }]
    }
  }
}
output url string = empty(allowedAddresses) ? '' : 'https://${app.properties.configuration.ingress.fqdn}'

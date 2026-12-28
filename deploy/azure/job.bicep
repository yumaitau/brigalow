// One database set-up job inside the private network. deploy.py deletes it as soon as it finishes.
// Anyone who can start it could read its passwords, so it mustn't be left behind.
targetScope = 'resourceGroup'
@allowed(['australiaeast', 'australiasoutheast'])
param location string = 'australiaeast'
param name string = 'brigalow'
param jobName string
param image string
param registryServer string
param command array
param settings array = []
param vaultName string

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: '${name}-setup-id' }
resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
  resource owner 'secrets' existing = { name: 'db-owner-password' }
  resource app 'secrets' existing = { name: 'db-app-password' }
}
resource environment 'Microsoft.App/managedEnvironments@2024-03-01' existing = { name: '${name}-env' }
resource job 'Microsoft.App/jobs@2025-01-01' = {
  name: jobName
  location: location
  tags: { app: 'brigalow', purpose: 'signing-test' }
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identity.id}': {} } }
  properties: {
    environmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      // Updating a big database takes a while. deploy.py waits longer than this.
      replicaTimeout: 1800
      replicaRetryLimit: 0
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      registries: [{ server: registryServer, identity: identity.id }]
      // Azure uses the identity to fetch the image and passwords. Code in the job can't use it.
      identitySettings: [{ identity: identity.id, lifecycle: 'None' }]
      secrets: [
        { name: 'owner', keyVaultUrl: vault::owner.properties.secretUri, identity: identity.id }
        { name: 'app', keyVaultUrl: vault::app.properties.secretUri, identity: identity.id }
      ]
    }
    template: {
      containers: [{
        name: 'job'
        image: image
        command: command
        resources: { cpu: json('0.5'), memory: '1Gi' }
        env: concat(settings, [
          { name: 'BRIGALOW_DB_PASSWORD', secretRef: 'owner' }
          { name: 'PGPASSWORD', secretRef: 'owner' }
          { name: 'APP_PASSWORD', secretRef: 'app' }
        ])
      }]
    }
  }
}

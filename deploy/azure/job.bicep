// One owner-run database job inside the private network. Delete it as soon as it finishes.
targetScope = 'resourceGroup'
@allowed(['australiaeast', 'australiasoutheast'])
param location string = 'australiaeast'
param name string = 'brigalow'
param jobName string
param image string
param registryServer string
param command array
param settings array = []
@secure()
param ownerPassword string
@secure()
param appPassword string

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: '${name}-id' }
resource environment 'Microsoft.App/managedEnvironments@2024-03-01' existing = { name: '${name}-env' }
resource job 'Microsoft.App/jobs@2024-03-01' = {
  name: jobName
  location: location
  tags: { app: 'brigalow', purpose: 'signing-test' }
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${identity.id}': {} } }
  properties: {
    environmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 300
      replicaRetryLimit: 0
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      registries: [{ server: registryServer, identity: identity.id }]
      secrets: [{ name: 'owner', value: ownerPassword }, { name: 'app', value: appPassword }]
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

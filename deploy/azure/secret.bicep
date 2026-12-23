// One secret in Key Vault, and the only identities that can read it. Nothing here can read it back.
param vaultName string
param secretName string
@secure()
param value string
@description('What the secret is for, shown beside it in the Azure portal.')
param about string
@description('Principal IDs of the managed identities that may read this secret and no other.')
param readers array

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = { name: vaultName }
resource secret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: vault
  name: secretName
  properties: { value: value, contentType: about }
}
// Key Vault Secrets User, on this secret only.
resource read 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for reader in readers: {
  scope: secret
  name: guid(secret.id, reader, 'read')
  properties: {
    principalId: reader
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
  }
}]

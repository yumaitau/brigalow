// One signing key, made inside the vault's HSM. If the name is already taken, Azure leaves that key alone.
param vaultName string
param keyName string

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = { name: vaultName }
resource key 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: keyName
  properties: {
    kty: 'RSA-HSM'
    keySize: 3072
    keyOps: ['sign', 'verify']
    attributes: { enabled: true, exportable: false }
  }
}
output id string = key.properties.keyUriWithVersion

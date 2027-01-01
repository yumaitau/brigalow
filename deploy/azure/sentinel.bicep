// A Log Analytics table for Brigalow's audit log, and the only identity allowed to write to it.
// Turn on Microsoft Sentinel for the workspace to use the table in rules and incidents.
param location string
param workspaceName string
param identityName string
@description('The ID of another Log Analytics workspace to use, such as your security team\'s. Empty means Brigalow\'s own.')
param securityWorkspaceId string = ''
@description('The Azure Monitor Private Link Scope from private-monitor.bicep. With one, entries are only accepted through it.')
param privateScope string = ''

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = { name: workspaceName }
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = { name: identityName }

var columns = [
  { name: 'TimeGenerated', type: 'datetime' }
  { name: 'Product', type: 'string' }
  { name: 'Organisation', type: 'string' }
  { name: 'Seq', type: 'long' }
  { name: 'Actor', type: 'string' }
  { name: 'ActorName', type: 'string' }
  { name: 'ActorLogin', type: 'string' }
  { name: 'Action', type: 'string' }
  { name: 'Subject', type: 'string' }
  { name: 'Details', type: 'dynamic' }
  { name: 'PrevHash', type: 'string' }
  { name: 'EntryHash', type: 'string' }
]
resource table 'Microsoft.OperationalInsights/workspaces/tables@2023-09-01' = if (empty(securityWorkspaceId)) {
  parent: workspace
  name: 'Brigalow_CL'
  properties: { schema: { name: 'Brigalow_CL', columns: columns } }
}
var other = split(empty(securityWorkspaceId) ? workspace.id : securityWorkspaceId, '/')
module otherTable 'sentinel-table.bicep' = if (!empty(securityWorkspaceId)) {
  name: 'brigalow-sentinel-table'
  scope: resourceGroup(other[2], other[4])
  params: { workspaceName: other[8], columns: columns }
}
// Entries come in through this endpoint.
resource collector 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: 'brigalow-dce'
  location: location
  properties: { networkAcls: { publicNetworkAccess: empty(privateScope) ? 'Enabled' : 'Disabled' } }
}
resource scope 'Microsoft.Insights/privateLinkScopes@2023-06-01-preview' existing = if (!empty(privateScope)) { name: privateScope }
resource scoped 'Microsoft.Insights/privateLinkScopes/scopedResources@2023-06-01-preview' = if (!empty(privateScope)) {
  parent: scope
  name: 'collector'
  properties: { linkedResourceId: collector.id }
}
// Without `kind: 'Direct'`, the rule has no address of its own, so the endpoint is the only way in.
resource rule 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'brigalow-audit-log'
  location: location
  properties: {
    dataCollectionEndpointId: collector.id
    streamDeclarations: { 'Custom-Brigalow': { columns: columns } }
    destinations: { logAnalytics: [{ name: 'workspace', workspaceResourceId: empty(securityWorkspaceId) ? workspace.id : securityWorkspaceId }] }
    dataFlows: [{ streams: ['Custom-Brigalow'], destinations: ['workspace'], transformKql: 'source', outputStream: 'Custom-Brigalow_CL' }]
  }
  dependsOn: [table, otherTable]
}
// Monitoring Metrics Publisher, on this rule only.
resource publish 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: rule
  name: guid(rule.id, identity.id, 'publish')
  properties: {
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '3913510d-42f4-4e42-8a64-420c390055eb')
  }
}
output endpoint string = collector.properties.logsIngestion.endpoint
output ruleId string = rule.properties.immutableId

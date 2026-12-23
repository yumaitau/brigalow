// A Log Analytics table for Brigalow's audit log, and the only identity allowed to write to it.
// Turn on Microsoft Sentinel for the workspace to use the table in rules and incidents.
param location string
param workspaceName string
param identityName string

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
resource table 'Microsoft.OperationalInsights/workspaces/tables@2023-09-01' = {
  parent: workspace
  name: 'Brigalow_CL'
  properties: { schema: { name: 'Brigalow_CL', columns: columns } }
}
resource rule 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: 'brigalow-audit'
  location: location
  kind: 'Direct'
  properties: {
    streamDeclarations: { 'Custom-Brigalow': { columns: columns } }
    destinations: { logAnalytics: [{ name: 'workspace', workspaceResourceId: workspace.id }] }
    dataFlows: [{ streams: ['Custom-Brigalow'], destinations: ['workspace'], transformKql: 'source', outputStream: 'Custom-Brigalow_CL' }]
  }
  dependsOn: [table]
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
output endpoint string = rule.properties.endpoints.logsIngestion
output ruleId string = rule.properties.immutableId

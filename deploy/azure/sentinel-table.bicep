// Brigalow's table in somebody else's Log Analytics workspace, which can be in another resource group or subscription.
param workspaceName string
param columns array

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = { name: workspaceName }
resource table 'Microsoft.OperationalInsights/workspaces/tables@2023-09-01' = {
  parent: workspace
  name: 'Brigalow_CL'
  properties: { schema: { name: 'Brigalow_CL', columns: columns } }
}

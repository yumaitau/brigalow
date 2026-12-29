// For a site that's only on your own network. Azure gives it a private address but no name, so this makes one that works
// from Brigalow's network. Link this zone to your other networks, or forward this name to it from your own DNS.
param domain string
param address string
param networkId string
param tags object

resource zone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: domain
  location: 'global'
  tags: tags
  resource link 'virtualNetworkLinks' = {
    name: 'net'
    location: 'global'
    properties: { registrationEnabled: false, virtualNetwork: { id: networkId } }
  }
  resource everything 'A' = {
    name: '*'
    properties: { ttl: 300, aRecords: [{ ipv4Address: address }] }
  }
}

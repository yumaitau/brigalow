# Solution Design 12 - Running on Azure

![What the templates create in Azure](images/azure.png)

*Figure 1. What the templates create in Azure*

The *Azure Deployment Guide* has the network, permissions and sizes in detail. The main points:

- Everything is in one Australian region.
- The database and sandboxes have no public address, and Key Vault refuses everyone outside Brigalow’s network.
- The website accepts connections only from networks you list.
- Brigalow signs in to Azure with a managed identity, so there’s no password to leak. The few passwords it can’t avoid, such as the database’s, are in Key Vault.
- One copy runs at a time.

![A production design to aim for](images/azure-production.png)

*Figure 2. A production design to aim for*

The second picture is what we recommend for production. The templates have an option for each part that’s different, apart from the firewall itself and the connection to it, which your network team makes. Those options are written and the templates compile, but nobody has deployed them in Azure yet. Two things differ from a fully closed design: the registry that sandboxes come from stays on the internet, and Brigalow itself still runs as one copy.

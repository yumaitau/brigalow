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

The second picture is what we recommend for production. We haven’t built it, and the templates don’t create all of it yet.

# Azure Deployment Guide 3 - How it's secured on Azure

## 3.1 The network

![The network, and what may talk to what](images/azure-network.png)

*Figure 1. The network, and what may talk to what*

| From | To | Port | Allowed? |
|----|----|----|----|
| Your listed networks | Brigalow | 443 | Yes |
| Anywhere else | Brigalow | any | **No** |
| Brigalow | Sandbox subnet | 8088 | Yes |
| Anything else | Sandbox subnet | any | **No** |
| Sandbox | Anywhere, including the internet and Azure’s own DNS and metadata services | any | **No** |
| Brigalow | Database | 5432, encrypted | Yes |
| Internet | Database | any | **No.** It has no public address |
| Brigalow | Key Vault, through its private endpoint | 443 | Yes |
| Internet | Key Vault | any | **No** |
| Brigalow | Entra ID, Azure, data collection endpoint | 443 | Yes |
| Brigalow | Microsoft Graph, your threat feeds, build systems and webhook, if you use them | 443 | Yes |
| Brigalow | Each timestamp service, if you use any. HTTPS only | 443 | Yes |
| Brigalow | Anywhere else | any | Yes. The template doesn’t limit it. A firewall can (section 11) |

## 3.2 Azure permissions

![Who can do what in Azure](images/azure-identity.png)

*Figure 2. Who can do what in Azure*

| Who | Role | On what |
|----|----|----|
| Brigalow | A custom role that can only read keys and sign | This vault only |
| Brigalow | Key Vault Secrets User | Each of its own passwords, one by one |
| Brigalow | AcrPull | This registry only |
| Brigalow | Azure Container Instances Contributor | The sandbox resource group only |
| Brigalow | A custom role that can only join containers to a subnet | The sandbox subnet only |
| Brigalow | Monitoring Metrics Publisher, if you add Sentinel | The data collection rule only |
| Brigalow | Application Mail.Send, if you add email. It’s given in Exchange, not Azure | One mailbox only |
| Database set-up jobs | Key Vault Secrets User | The two database passwords only |
| Database set-up jobs | AcrPull | This registry only |
| People | None | Nobody is given a role that opens the vault |

Brigalow can use the signing key, but it can’t change, copy or delete keys. Azure’s ready-made **Key Vault Crypto User** role allows more than that, so the template makes a smaller one.

The template puts keys and passwords in through Azure Resource Manager, which can add them but can’t read passwords back. That’s why nobody needs access to what’s inside.

## 3.3 Where the passwords are

Every password is in Key Vault. The deployment tool makes them, so you never see, type or store one. There are two exceptions, and the tool asks you to type them: a threat feed’s password, which its owner gives you, and a webhook’s key, which the other system needs too.

| Password                   | Who can read it                              |
|----------------------------|----------------------------------------------|
| Website’s database login   | Brigalow, and database set-up jobs           |
| Database owner             | Database set-up jobs only. The website can’t |
| Fetching the sandbox image | Brigalow                                     |
| Each threat feed           | Brigalow                                     |
| The webhook’s key          | Brigalow                                     |

Everything else signs in as a managed identity and has no password: the vault, the audit log, email and the image registry. To replace the passwords, follow SOP 18.

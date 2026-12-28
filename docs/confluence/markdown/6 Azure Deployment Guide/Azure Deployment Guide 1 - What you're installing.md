# Azure Deployment Guide 1 - What you're installing

Brigalow checks PowerShell scripts and signs the ones that pass. If you turn them on, it also takes Office files with macros, and Windows programs and installers. A person has to approve every one of those. On Azure it runs in your own subscription, in an Australian region, and uses Microsoft Entra ID for sign-in.

![What the templates create in Azure](images/azure.png)

*Figure 1. What the templates create in Azure*

| Azure service | What it does here | Size in our template |
|----|----|----|
| **Container Apps** | Runs Brigalow’s website and API | One copy, 0.5 CPU, 1 GB of memory |
| **Container Instances** | Scans each upload, and runs scripts, in a throwaway sandbox | 2 CPU, 4 GB, for a few minutes per upload. The Windows sandbox, if you turn it on, takes about six minutes a script |
| **Key Vault Premium** | Holds the signing keys in an HSM, and every password | RSA 3072-bit keys that can’t be exported |
| **Private endpoint** | The only way in to Key Vault | One |
| **Azure Database for PostgreSQL** | Keeps uploaded files, decisions and the audit log | Version 16, Burstable B1ms, 32 GB |
| **Container Registry** | Holds the Brigalow and sandbox images | Basic |
| **Log Analytics** | App logs, every use of the vault, and the audit table for Microsoft Sentinel | 30 days, up to 1 GB a day |
| **Data collection endpoint and rule** | The way in to the audit table, if you use Sentinel | One of each |
| **Virtual Network** | Keeps the database, vault and sandboxes private | Four subnets |
| **Managed identity** | How Brigalow signs in to Azure, with no password | Two: one for the website, one for database set-up jobs |

## 1.1 What you’ll have at the end

- A website your staff sign in to with their work account
- A signing key that has never existed outside the HSM
- Harmless scripts signed automatically, and risky ones sent to a reviewer
- An audit log, with a copy in Log Analytics if you want one
- Emails to reviewers and administrators, checks against threat lists, Office macros, and programs and installers, if you want them

## 1.2 How long it takes

Allow about an hour, plus however long your certificate authority takes to issue one certificate. Creating the Azure resources takes 5 to 15 minutes of that.

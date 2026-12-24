# Azure Deployment Guide 14 - Remove Brigalow

> **Danger:** This deletes the uploaded files, decisions and audit log. Download the audit log as evidence first, and check with your records team.

1.  If you’re stopping for good, remove the certificate from *Trusted Publishers* on your computers, and from your App Control policy if you have one. Scripts will stop running under `AllSigned`, and App Control will block the programs you signed.

2.  Delete both resource groups:

    ``` bash
    az group delete --subscription "$S" -n "$G-sandbox"
    az group delete --subscription "$S" -n "$G"
    ```

3.  In Entra ID, delete the **Brigalow** app registration and the four groups.

The vault can be recovered for 90 days after you delete it, and nobody can remove it for good before then. To install Brigalow again in that time, use a different resource group name, because the vault’s name comes from it.

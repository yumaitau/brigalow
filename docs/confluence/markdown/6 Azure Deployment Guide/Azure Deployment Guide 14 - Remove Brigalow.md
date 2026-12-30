# Azure Deployment Guide 14 - Remove Brigalow

> **Danger:** This deletes the uploaded files, decisions and audit log. Download the audit log as evidence first, and check with your records team.

1.  If you’re stopping for good, change your Windows computers first, in the order that *Take signing away again* gives in the *Administrator Guide*, guide 9. **Don’t start with the certificate.** While `AllSigned` or App Control is on, taking it away stops every script and program you signed.

2.  Delete both resource groups:

    ``` bash
    az group delete --subscription "$S" -n "$G-sandbox"
    az group delete --subscription "$S" -n "$G"
    ```

3.  In Entra ID, delete the **Brigalow** app registration and the four groups.

The vault can be recovered for 90 days after you delete it, and nobody can remove it for good before then. To install Brigalow again in that time, use a different resource group name, because the vault’s name comes from it.

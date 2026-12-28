# SOP 18 - Replace the passwords

| Procedure |  |
|----|----|
| Purpose | Replace the passwords Brigalow uses, all of which are in Key Vault |
| Who | Azure operator |
| When | Every year, and straight away if you think one has been seen |
| Time | 30 minutes. The site can’t be used for about five of them |

Nobody has to choose, type or see these passwords. The tool makes new ones and puts them straight into Key Vault. The signing key isn’t a password, so use SOP 8 for that.

**Before you start.** Tell people when it will happen. Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

1.  Replace the database owner’s password. This also puts the template’s other settings back, so repeat any changes you made in section 11 of the *Azure Deployment Guide*:

    ``` bash
    deploy --stage azure
    ```

2.  Replace the website’s database password and the one that fetches the sandbox image. **This does both in one go,** because the site can’t work properly between them. If the first fails, run it again:

    ``` bash
    deploy --stage passwords && source "$W/app-command"
    ```

3.  For each threat feed with a password, get a new one from its owner. Then run this and type it in:

    ``` bash
    deploy --stage feed-password --feed "<feed name>"
    ```

**Check it worked.** `/healthz` says `ok`, a harmless script gets signed (after someone approves it, if a person reads every script), and **Threat lists** shows a new time under **Last updated**.

**If it goes wrong.** Run the step again. Each one makes a new password and sets it in both places.

**Record.** The date, which passwords you replaced, and why.

> **Note:** Old versions stay in the vault’s history, but they no longer open anything. The vault’s log shows every time a password is read. Addresses that start with `10.60.` are Brigalow’s own network, and anything else needs explaining:
>
> ```kusto
> AZKVAuditLogs
> | where OperationName == "SecretGet"
> | project TimeGenerated, RequestUri, CallerIpAddress,
>     ClientId = tostring(Identity.claim.appid), ResultSignature
> ```

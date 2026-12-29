# Azure Deployment Guide 13 - Upgrade

Always upgrade the test site first.

Note the time and the version you have now (`git log -1`), in case you need to go back. Get the new version, open a working session, and check that nothing is **Checking**. Build both images as in section 5.3, then apply database changes before starting the new version:

``` bash
deploy --stage migrate && source "$W/app-command"
```

If the update fails, the new version isn’t started. The command waits up to 12 minutes for Azure to hand over what went wrong, then shows it. If the new version doesn’t start, the command says so and the old one keeps running.

**Turning on `--macros` or `--programs` for the first time?** Do all of this first, then add the option to `$W/app-command` and run it again. An old sandbox image can’t scan those files, and programs need database migration 19.

## 13.1 If your private folder has a file called `owner_password`

You installed an earlier version, which kept passwords in that folder. Do this once instead. It moves every password into Key Vault, replaces them all, and closes the vault to the internet. The site is unavailable for about 10 minutes, so tell people first.

1.  Build both images as in section 5.3, then run:

    ``` bash
    deploy --stage azure && deploy --stage passwords && deploy --stage migrate && source "$W/app-command"
    ```

2.  Check that you can sign in, and that a harmless script gets signed once someone approves it. If you let plain scripts through without a reviewer, it’s signed by itself. If you use Microsoft Sentinel, choose **Send a test entry** too, and check that it arrives.

3.  Delete the old passwords, which no longer work, and the permissions nobody needs now:

    ``` bash
    rm -f "$W/owner_password" "$W/app_password" "$W/sandbox_registry"
    V=$(az keyvault show --subscription "$S" -n "$(output vaultName)" --query id -o tsv)
    for role in "Key Vault Crypto User" "Key Vault Crypto Officer"; do
      az role assignment delete --subscription "$S" --role "$role" --scope "$V"
    done
    # Only if you use Sentinel:
    az resource delete --subscription "$S" -g "$G" --resource-type Microsoft.Insights/dataCollectionRules -n brigalow-audit
    ```

    “No matched assignments” means that role was already gone, which is fine.

**Check it worked:**

1.  Open `/healthz`. It should say `"status":"ok"`.
2.  Upload a harmless script. If a person reads every script, check that it’s signed after someone approves it. Otherwise, check that it’s signed by itself.
3.  If you use Sentinel, check that its page says **Up to date**.
4.  If you’ve turned on Office files or programs, check that the upload form on the **Scripts** page still offers them.

## 13.2 If an upgrade goes wrong

If the new version doesn’t start, Azure keeps the old one running. Fix the setting it’s complaining about and run the command again. The messages are in Log Analytics:

```kusto
ContainerAppConsoleLogs
| where ContainerAppName == "brigalow"
| top 50 by TimeGenerated desc
| project TimeGenerated, Log
```

The command waits for the new version, and says so if it hasn’t started after five minutes.

If the new version runs but isn’t right, SOP 14 says how to go back. An older version refuses to start on a database that’s been updated, so that can mean going back to a copy of the database too.

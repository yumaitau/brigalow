# Azure Deployment Guide 13 - Upgrade

Always upgrade the test site first.

Note the time and the version you have now (`git describe --tags --always`), in case you need to go back. Read what each version changes. **Clone the repository again, into a new folder,** then get the new version with `git checkout v1.122` and check it, as in *Before you start*. Your private folder stays where it is. Open a working session in the new folder, and check that nothing is **Checking**. Build both images as in section 5.3, then apply database changes before starting the new version:

``` bash
deploy --stage migrate && source "$W/app-command"
```

If the update fails, the new version isn’t started. The command waits up to 12 minutes for Azure to hand over what went wrong, then shows it. If the new version doesn’t start, the command says so and the old one keeps running. If the update changed the database, fix it straight away, because the old version can’t start again once it stops.

**Turning on `--macros` or `--programs` for the first time?** Do all of this first, then add the option to `$W/app-command` and run it again. An old sandbox image can’t scan those files, and programs need database migration 19.

**Check it worked:**

1.  Open `/healthz`. It should say `"status":"ok"`.
2.  Upload a harmless script. If a person reads every script, check that it’s signed after someone approves it. Otherwise, check that it’s signed by itself.
3.  If you use Sentinel, check that its page says **Up to date**.
4.  If you’ve turned on Office files or programs, check that the upload form on the **Scripts** page still offers them.

## 13.1 If an upgrade goes wrong

If the new version doesn’t start, Azure keeps the old one running. Fix the setting it’s complaining about and run the command again. **If the upgrade changed the database, do that straight away,** because the old version can’t start again once it stops. The messages are in Log Analytics:

```kusto
ContainerAppConsoleLogs
| where ContainerAppName == "brigalow"
| top 50 by TimeGenerated desc
| project TimeGenerated, Log
```

The command waits for the new version, and says so if it hasn’t started after five minutes.

If the new version runs but isn’t right, SOP 14 says how to go back. An older version refuses to start on a database that’s been updated, so that can mean going back to a copy of the database too.

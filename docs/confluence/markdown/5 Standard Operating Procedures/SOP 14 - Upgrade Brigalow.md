# SOP 14 - Upgrade Brigalow

| Procedure |                                                              |
|-----------|--------------------------------------------------------------|
| Purpose   | Move to a newer version safely                               |
| Who       | Azure operator                                               |
| When      | A new version is available. Test site first, then production |
| Time      | 45 minutes, with a few minutes’ interruption                 |

**Before you start**

- Read what’s changed, and look for new settings.
- Check that the test site has run the new version for at least a few days.
- Tell people when it will happen. Anyone partway through signing in will have to start again.

**Steps**

1.  Note the time. You’d restore the database to this moment if you had to go back.

2.  Download the audit log as evidence (SOP 13).

3.  Get the new version: `git fetch --tags`, then check out the version you tested.

4.  Open a working session (*Azure Deployment Guide*, section 12). Check that nothing is **Checking**.

5.  Build both images. The malware scanner and the rules that read scripts are in the second one:

    ``` bash
    az acr build --subscription "$S" -r "$R" -t brigalow:1 --platform linux/amd64 --target production .
    az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
    ```

6.  Update the database, then start the new version:

    ``` bash
    deploy --stage migrate && source "$W/app-command"
    ```

    If the update fails, the new version isn’t started. The command waits up to 12 minutes for Azure to hand over what went wrong, then shows it. Fix that and run the same line again. If it says the update may still be running, follow what it says first.

    **Always run `app-command`, and don’t type the command yourself.** Every run starts from nothing, so an option that’s left out would turn that feature off. If one was there last time and isn’t now, the command stops, says which, and changes nothing.

**Check it worked.** `/healthz` says `ok`, a harmless script gets signed (after someone approves it, if a person reads every script), a risky one waits for review, and the SIEM page says **Up to date**. If you’ve turned on Office macros or programs, the **Scripts** page still accepts them.

**If it goes wrong.** If the new version doesn’t start, Azure keeps the old one running, but an older version won’t run on a database that’s been updated once it restarts. Look at the messages in Log Analytics and fix the setting.

**There’s no quick way back after the database has been updated.** You’d rebuild the old version, restore the database to the time from step 1, and point Brigalow at the restored copy by hand. We haven’t rehearsed that, so try each upgrade on the test site first.

**Record.** The change number, both versions, and the result of each check.

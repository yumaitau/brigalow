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

1.  Note the time, and the version you have now, which `git rev-parse HEAD` shows. If you had to go back, you’d restore the database to this moment and build that version.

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

**If the new version doesn’t start,** the command says so after five minutes. Azure keeps the old one running, with its old settings. **Don’t leave it like that if the upgrade changed the database,** because the old version can’t start again once it stops. Look at the messages in Log Analytics, fix the setting and run `app-command` again.

**If it runs but isn’t right, go back:**

1.  Keep the new version’s folder for every `deploy` command, because the older tool may not know which database this site has. Get the version you had before in a second folder, and build both images from there (step 5):

    ``` bash
    git worktree add ../brigalow-earlier <the version you had> && cd ../brigalow-earlier
    ```

2.  Go back to the first folder and run `source "$W/app-command"`. If the upgrade didn’t change the database, that’s all.

3.  If the old version doesn’t start and its messages say the database was updated by a newer version, go back to a copy of the database from before the upgrade. Restore it to the time from step 1 and move to it, as in SOP 15. **Anything uploaded, decided or signed since then is lost from Brigalow,** so download the audit log first.

> **Good:** We did both on Azure on 29 December 2026. The upgrade took 3 minutes, and the site answered every check while it ran. Going back to the earlier version, on another copy of the database, took 6.

**Record.** The change number, both versions, and the result of each check.

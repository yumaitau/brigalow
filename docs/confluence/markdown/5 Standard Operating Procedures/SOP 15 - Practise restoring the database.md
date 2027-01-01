# SOP 15 - Practise restoring the database

| Procedure |                                                           |
|-----------|-----------------------------------------------------------|
| Purpose   | Prove the backups work, and know how long a restore takes |
| Who       | Azure operator                                            |
| When      | Every six months, and before going live                   |
| Time      | About 20 minutes                                          |

This makes a temporary copy and leaves the real database alone. The copy costs money while it exists, so finish on the same day.

1.  Open a working session (*Azure Deployment Guide*, section 12).

2.  Restore the latest backup to a new server. The first line finds the database this site uses now. To choose a time, add `--restore-time`, such as `2027-02-01T09:00:00Z`.

    ``` bash
    PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
    az postgres flexible-server restore --subscription "$S" -g "$G" \
      -n "$PG-drill" --source-server "$PG" --yes
    ```

3.  Check what’s inside. The database can only be reached from inside its network, so this runs a small job there. It uses Brigalow’s limited login and changes nothing.

    ``` bash
    deploy --stage check-restore --server "$PG-drill"
    ```

4.  Wait ten minutes, then read the answer in Log Analytics:

    ```kusto
    ContainerAppConsoleLogs
    | where JobName == "db-check"
    | project TimeGenerated, Log
    ```

    If the job fails, check whether you’ve replaced the passwords (SOP 18) since the time you restored to. The copy still has the old one.

5.  Delete the copy. **Check that the name ends in `-drill` before you press Enter.**

    ``` bash
    az postgres flexible-server delete --subscription "$S" -g "$G" -n "$PG-drill"
    ```

**Check it worked.** The last entry number matches the audit log at the time you restored to.

**Record.** How long the restore took, the entry number, and anything that didn’t go to plan.

> **Good:** We did this on Azure on 23 December 2026. The copy was ready in 8 minutes with every audit entry. A larger database takes longer.

## Move Brigalow to a restored copy

This is for a real disaster, such as a damaged database. If someone deleted the server itself, Azure can bring it back for five days. Do that first, with [Microsoft’s steps](https://learn.microsoft.com/azure/postgresql/backup-restore/how-to-restore-deleted-server). We haven’t tried it.

Everything since the time you restore to is lost from Brigalow: uploads, decisions and audit entries. Signed files that people already have keep working.

1.  Tell people to stop using the site.

2.  Restore a copy (step 2 above). For damage, choose a time just before it with `--restore-time`. Use a name you’re happy to keep, because this becomes the real one.

3.  Check what’s inside (steps 3 and 4). Compare the last entry number with your SIEM, which still has the entries that are missing.

4.  **List what security changes would be undone.** The copy is from an earlier time, so it doesn’t know about anything done in Brigalow since then. In your SIEM, look for these, and have someone ready to do them again as soon as the site is back:

    - people who were blocked, and roles that were taken away
    - signing keys and API tokens that were turned off
    - signed files that were stopped, and requests that were rejected or withdrawn
    - new signing policies

    If someone was blocked because of an attack, take away their access in Entra ID before you go on.

5.  Move the site to it:

    ``` bash
    deploy --stage use-restored --server <name of the copy> && source "$W/app-command"
    ```

    This gives the database’s owner a new password, sets the website’s login, brings the copy up to date with the version you run, and then starts Brigalow on it. If it stops part way, the site stays on its old database. Run the same line again.

6.  Do the security changes from step 4 again.

7.  **If you’d chosen a second copy of the database, or more storage, give this one its own.** A restore never brings the second copy, and the Azure template doesn’t know this database. Step 5 shows the commands for what’s missing. Changing the tier stops the site for a few minutes, so choose a quiet time. For a second copy, they’re:

    ``` bash
    PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["database_server"])' "$W/state.json"); echo "$PG"
    az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --tier GeneralPurpose --sku-name Standard_D2ds_v5
    az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --zonal-resiliency Enabled
    ```

    The last line needs version 2.87.0 or later of the Azure CLI. We haven’t tried this step in Azure.

8.  Store the private folder again. It now says which database this site has, and later upgrades need that.

9.  **If you use a webhook,** messages that were waiting at the time you restored to, and are less than a day old, are sent again. They have the same `event_id`, so a system that looks for repeats ignores them. Messages from after that time are gone from Brigalow.

10. Sign a test file. Look on the **Scripts** page for anything people sent since the time you restored to, and ask them to send it again.

**Tell your auditors.** The log goes on from the last entry in the copy, so your SIEM now has two entries for some numbers: one from before the restore, and one from after. An entry called `database.moved` marks where the second lot starts, and says which was the last entry in the copy. In the SIEM, `TimeGenerated` tells them apart. The first ones are now the only record of what was lost, so keep them.

The old server isn’t touched, so keep it until you’re sure. To go back to it, run step 5 with its name. If you delete it, running `deploy --stage azure` one day makes it again, empty and in the small size. The site doesn’t use that one, so you can delete it again. If the old server has a second copy, you pay for that too. `deploy --stage azure` shows the command that removes only the copy.

> **Good:** We did this on Azure on 29 December 2026. The copy was ready in 7 minutes, and moving to it took another 5 and a half. A file that was stopped before the backup was still stopped, and a new one was signed.

## If the whole environment is gone

This is for when the resource group was deleted, or its Azure region is away for a long time. We’ve tried the parts we could on our own computer, not on Azure.

**What goes on working:** every file that’s already signed, on every computer that trusts the certificate, as long as it has a timestamp. Nobody needs Brigalow to run them.

**What you’d have left**

| Where | What |
|----|----|
| Your SIEM | The audit log: who sent, approved and rejected what, and why |
| Your own repositories and file shares | The originals and the signed copies |
| The private folder, if you keep a copy outside Azure | The settings of this site |
| The database’s backups | **Nothing, unless you chose otherwise.** They’re in the same region as the server, for 7 days, and go when the server does. If only the server was deleted, see the start of *Move Brigalow to a restored copy* |
| The signing key | It stays in its vault. A deleted vault can be recovered for 90 days. If a region fails, Microsoft may move the vault to the paired region, which can take hours |

**Get signing again**

1.  Install Brigalow again with the *Azure Deployment Guide*, in a resource group with a new name. It starts empty, with a key of its own.
2.  Have your certificate authority sign a certificate for the new key, and get it onto every computer **beside the old one** (SOP 8, steps 5 to 11).
3.  Give people their roles again (SOP 1), and set up the builds, email, SIEM and threat lists.
4.  Send only what has to change. Files that are already signed don’t have to be signed again.
5.  Keep the old audit log from your SIEM. The new site’s log starts at 1.

If you do have a copy of the database, a new site can use it with the new key. In our test, everything was there and the old signed files could still be downloaded. Until there was a new key and new policies (SOP 8), every new file and every approved one failed, with *The signing service didn’t respond*.

> **Warning:** **Decide before you install whether you need a copy in another region.** Azure can keep the backups in the paired region as well, but [only if that’s chosen when the database server is created](https://learn.microsoft.com/azure/postgresql/backup-restore/concepts-backup-restore). Our template doesn’t choose it: `geoRedundantBackup` in `deploy/azure/main.bicep` is `Disabled`. We haven’t tried it with `Enabled`. Ask your records team too, because it puts uploaded files in a second region.

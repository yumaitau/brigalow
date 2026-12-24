# SOP 15 - Practise restoring the database

| Procedure |                                                           |
|-----------|-----------------------------------------------------------|
| Purpose   | Prove the backups work, and know how long a restore takes |
| Who       | Azure operator                                            |
| When      | Every six months, and before going live                   |
| Time      | About 20 minutes                                          |

This makes a temporary copy and leaves the real database alone. The copy costs money while it exists, so finish on the same day.

1.  Open a working session (*Azure Deployment Guide*, section 12).

2.  Restore the latest backup to a new server. To choose a time, add `--restore-time`, such as `2027-02-01T09:00:00Z`.

    ``` bash
    PG=$(az postgres flexible-server list --subscription "$S" -g "$G" --query "[0].name" -o tsv)
    az postgres flexible-server restore --subscription "$S" -g "$G" \
      -n "$PG-drill" --source-server "$PG" --yes
    ```

3.  Check what’s inside. The database can only be reached from inside its network, so this runs a small job there. It uses Brigalow’s limited login and changes nothing.

    ``` bash
    deploy --stage check-restore --server "$PG-drill"
    ```

4.  Wait two minutes, then read the answer in Log Analytics:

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

**In a real disaster.** Stop people using the site, restore to a new server, and compare the last audit entry with your SIEM. Then point Brigalow at the new server by changing `db_host` in its settings. The tool can’t do that yet and we haven’t rehearsed it, so plan it first.

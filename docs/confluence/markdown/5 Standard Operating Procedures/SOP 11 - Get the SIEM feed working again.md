# SOP 11 - Get the SIEM feed working again

| Procedure |                                                       |
|-----------|-------------------------------------------------------|
| Purpose   | Get audit entries flowing to your security team again |
| Who       | Administrator and Azure operator                      |
| When      | The SIEM page says **Not getting through**            |
| Time      | 15 to 60 minutes                                      |

Nothing is lost while it’s down. Brigalow remembers the last entry that arrived and carries on from there, trying again at least every five minutes.

1.  Open the SIEM page and read **What’s wrong** and since when.

    ![A connection that isn’t getting through](images/siem-failing.png)

    *Figure 1. A connection that isn’t getting through*

2.  Fix the cause:

    | Likely cause | What to do |
    |----|----|
    | The token was refused | Make a new token in the SIEM, replace the token file and restart Brigalow |
    | The address didn’t answer | Check the SIEM is running, and that the network allows the connection |
    | The certificate isn’t trusted | Check whether the SIEM’s certificate was replaced. Update `tls_ca_file` if you use your own authority |
    | Microsoft Sentinel refused it | Check that Brigalow’s managed identity still has the **Monitoring Metrics Publisher** role on the `brigalow-audit-log` data collection rule, and that the `brigalow-dce` data collection endpoint still exists |
    | The page has no connection at all | Someone used `--turn-off sentinel`. Put `--sentinel` back in `app-command` and run it |

3.  Wait up to five minutes, then refresh the page.

4.  Choose **Send a test entry**.

**Check it worked.** The page says **Up to date**. In Microsoft Sentinel, this shows no missing entries:

```kusto
Brigalow_CL
| summarize Entries = dcount(Seq), First = min(Seq), Last = max(Seq)
| extend Missing = Last - First + 1 - Entries
```

**Record.** How long it was down, and why.

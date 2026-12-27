# Test Evidence 9 - What the audit log showed

| What we did | What happened |
|----|----|
| Counted the entries in Microsoft Sentinel | All 431 were there, each with the same fingerprint as in Brigalow |
| Checked the downloaded log with `brig audit verify` | It passed |
| Followed SOP 13 on our test site on 28 December 2026: downloaded the log, checked it, and looked up the last entry in Microsoft Sentinel | All 2,961 entries passed, and the last one had the same hash in both |
| Changed one ticket number in a copy and checked again | It failed, and named the entry |

![Morgan reads who did what, and when](images/windows-lab-audit-log.png)

*Figure 1. Morgan reads who did what, and when*

![The Sentinel page](images/windows-lab-sentinel.png)

*Figure 2. The Sentinel page*

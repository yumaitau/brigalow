# Audit log, SIEM and large script evidence

Checked on 23 December 2026 (Australian time) on the test deployment in Azure Australia East. The audit log itself isn't published here, because it names real people.

| What we did | What happened |
| --- | --- |
| Sent the whole audit log to a Log Analytics table, the way Microsoft Sentinel reads it | All 173 entries arrived, from 1 to 173, with no gaps and no repeats |
| Downloaded the log as evidence and ran `brig audit verify` | 172 entries verified |
| Changed one word in a copy and ran it again | Refused: `audit verification failed at seq 16: entry hash mismatch` |
| Uploaded a 3 MB script | Checked, signed and downloaded |
| Uploaded a script with a serious finding hidden behind 400 small ones | Blocked, with the serious finding listed first |
| Upgraded a deployment that already had decisions in it | Who approved earlier scripts, and when, was filled in from the audit log |

The count came from this query:

```kusto
Brigalow_CL | summarize Rows=count(), Entries=dcount(Seq), First=min(Seq), Last=max(Seq)
```

Splunk, HTTPS and syslog were tested against a local stand-in, not a real product. That test includes an outage in the middle. See AT-SIEM-01 in the [acceptance tests](../../acceptance-tests.md).

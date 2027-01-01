# Audit log, SIEM and large script evidence

Checked on 23 December 2026 (Australian time) on the test deployment in Azure Australia East. The audit log itself isn't published here, because it names real people.

**Update, 24 December 2026:** after we had used the site with five test accounts, all 431 entries were in Sentinel, with the same hashes. See the [Windows test](../windows-lab/README.md#in-brigalow).

| What we did | What happened |
| --- | --- |
| Sent the whole audit log to a Log Analytics table, the way Microsoft Sentinel reads it | All 173 entries arrived, from 1 to 173, with no gaps and no repeats |
| Downloaded the log as evidence and ran `brig audit verify` | 172 entries verified |
| Changed one word in a copy and ran it again | Refused: `audit verification failed at seq 16: entry hash mismatch` |
| Uploaded a 3 MB script | Checked, signed and downloaded |
| Uploaded a script with a serious finding hidden behind 400 small ones | Blocked, with the serious finding listed first |
| Upgraded a deployment that already had decisions in it | Who approved earlier scripts, and when, was filled in from the audit log |
| Restored the database to a new server, checked it, then deleted it | Ready in 8 minutes. The last audit entry was 183, the same as the live site |
| Sent a test entry from the Sentinel page | It reached the table, with all 183 entries present |
| Ran a script in the sandbox that tried to reach other systems | **The first try could look up a name through Azure's own DNS.** "Deny everything" doesn't cover that service. With rules that name Azure's DNS, metadata and licensing services, nothing got through |
| Asked Microsoft Graph to send an email from a mailbox that doesn't exist | The managed identity signed in without a password. Graph said there's no such mailbox, and the Email page said so too. No email was sent |
| Connected to MITRE ATT&CK's TAXII 2.1 server | Connected and up to date |

The count came from this query:

```kusto
Brigalow_CL | summarize Rows=count(), Entries=dcount(Seq), First=min(Seq), Last=max(Seq)
```

## Passwords and the vault

Checked the same day, after every password moved into a Key Vault that's closed to the internet.

| What we did | What happened |
| --- | --- |
| Installed Brigalow from nothing in an empty resource group, using only the scripts in `deploy/azure` | Ready in about 17 minutes, and healthy. No password was typed, shown or saved |
| Tried to read the vault from the internet, signed in as the Azure Owner | Refused, and the vault's log recorded it |
| Listed who has a role on the new site | Two identities, Brigalow and the set-up jobs, and no people. Brigalow has no role on the database owner's password |
| Ran a set-up job that asked Azure for its own identity's token | Refused. The same job got one when we deliberately allowed it |
| Rejected the private connection of a test vault, with a job inside the network reading from it | It could read before. Within a minute it was refused. After we approved the connection again, it could read once more |
| Signed a script on the live site, then compared the vault's log with Brigalow's | Both show one signature, in the same second. The vault's came from inside Brigalow's network. The log took about 20 minutes to start after we turned it on |
| Did the same to a whole Brigalow site, following SOP 9 | It showed as unavailable straight away and couldn't sign. It was back 28 seconds after we reconnected it, with no restart |
| Gave a threat feed a made-up password in Key Vault | The feed loaded, and the vault's log shows Brigalow reading that password from inside its own network. MITRE's feed doesn't need one, so this shows where the password came from, not that a feed accepted it |
| Moved the live test site to the new design and replaced every password | About 8 minutes. A harmless script was then signed and a dangerous one blocked |
| Sent the audit log through a data collection endpoint and rule | All 253 entries were in the table, with no gaps or repeats, including the 11 made after the move |

## Email from another tenant

Checked the same day, with Brigalow in one Microsoft Entra tenant and the mailbox in another.

| What we did | What happened |
| --- | --- |
| Turned on email before the mailbox's tenant had approved the app | Microsoft refused the sign-in, and the Email page said that organisation hadn't approved it. The emails waited |
| Approved the app there, and let it send from one shared mailbox | The next email was accepted within seconds, with no password anywhere |
| Uploaded a script that needs a reviewer | The reviewer was emailed about a minute after they next signed in, and confirmed it arrived and looked right |

## Other SIEMs

Splunk, HTTPS and syslog were tested against a local stand-in, not a real product. That test includes an outage in the middle. See AT-SIEM-01 in the [acceptance tests](../../acceptance-tests.md).

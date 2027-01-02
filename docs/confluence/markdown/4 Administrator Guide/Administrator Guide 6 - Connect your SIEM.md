# Administrator Guide 6 - Connect your SIEM

A SIEM is where your security team watches for trouble across every system. Brigalow sends it a copy of every audit entry.

![How an entry reaches your SIEM](images/guide-siem.png)

*Figure 1. How an entry reaches your SIEM*

Brigalow sends entries in order, starting with the first one ever made. It only moves on when your SIEM accepts an entry. If the SIEM is down, it keeps trying and catches up later. An entry can arrive twice, but is never skipped. `Seq` is unique, so use it to remove repeats.

## 6.1 Check it’s working

![The Sentinel page](images/siem.png)

*Figure 2. The Sentinel page*

1.  Choose **Sentinel**, **Splunk** or **SIEM** in the menu. The name depends on what’s connected.
2.  Look at the status.
3.  If you’re an administrator, choose **Send a test entry**.
4.  Open **Find it in**, then copy the first search and run it in your SIEM. Your test entry has the action `siem.tested`. Microsoft Sentinel can take a few minutes to show it.

| Status | What it means | What to do |
|----|----|----|
| **Up to date** | Your SIEM has confirmed every entry | Nothing |
| **Sent** | Every entry has gone by syslog, which doesn’t confirm arrival | Check at the other end now and then |
| **Catching up** | New entries are on their way | Nothing. It clears in a few seconds |
| **Not getting through** | Your SIEM isn’t accepting entries | Read **What’s wrong** and follow SOP 11 |

## 6.2 What you can connect

| Kind | Confirms arrival? | Tested against |
|----|----|----|
| Microsoft Sentinel | Yes | A real Log Analytics workspace in Azure |
| Splunk | Yes | A local stand-in, not a real Splunk |
| HTTPS (anything that accepts JSON) | Yes | A local stand-in |
| Syslog over TLS (QRadar, ArcSight and others) | No | A local stand-in |

For Sentinel on Azure, add `--sentinel` when you deploy. The Azure deployment tool can’t set up the others. If you run Brigalow on your own server, you can connect them in its settings file. `docs/guides/siem.md` in the repository says how.

## 6.3 Alerts worth setting up

| Watch for | `Action` | Why |
|----|----|----|
| A file matched malware, or was blocked | `script.scanned`, with `Details.route` equal to `block` | Someone may have an infected file, or be testing the limits |
| Someone uploaded a program or installer | `script.uploaded`, where `Details.origin` isn’t empty | Someone wants new software trusted. `Details.origin` is where they say it came from |
| A build sent a file from a branch you don’t expect | `script.uploaded`, with `Details.build.ref` and `Details.build.repository` | `Details.build` is what the build system vouches for, and it has the commit too. It’s missing for a person or an API token |
| Someone’s access changed in Brigalow | starts with `access.` | New approvers and administrators matter |
| Someone signed in with a new name or address | `person.renamed` | Usually a marriage or a new address. Look closely if the new name is like an approver’s or an administrator’s. `Details.was` has the old one |
| Someone got or lost a role in one project | `access.projects_changed` | `Details.roles` and `Details.was` have each role with its project. A role from a group isn’t there |
| Someone joined a Brigalow group | In Entra ID’s own audit log, not Brigalow’s | It gives them the same power, and Brigalow can’t see it happen |
| A key changed | starts with `key.` | This should only happen when you’ve planned it |
| A policy was created | `policy.created` | It could lower the number of approvals. `Details.name` says which policy, and `Details.approvals` how many people have to approve. Look closely at a 0. If you ask for a second person, `Details.proposed_by` is the first one |
| Someone changed how long files are kept | `retention.changed` | You have 24 hours before anything is deleted |
| Someone changed how often owners are asked | `review.period_changed` | `Details.months` is empty if nobody is asked any more |
| A signed file got another owner | `script.owner_changed` | `Details.was` and `Details.owner` say who. Many at once usually means that somebody has left |
| An owner said that a file is still needed | `script.still_needed` | Nothing to worry about. `Details.reason` says why. The same few words for a hundred files in an hour are worth a question |
| A signed file turned up on a threat list | `threat.found_later` | It may already be on computers |
| A signed file is now blocked | `script.found_later`, with `Details.concern` equal to `harmful`, or `script.stopped` | It may already be on computers |
| An approval stopped counting | `approval.lapsed` | `Details.reason` says why: `blocked`, `no_role`, `left_group` or `not_confirmed`. The first three mean that someone who’s been blocked, or has lost the role or left the policy’s group, had approved a file |
| An approved file has to wait, because the timestamp or signing service is away, or nobody can tell whether the certificate was revoked | `request.waiting` | It’s recorded once for each file, and `Details.reason` says why. Several within a few minutes mean that nothing is being signed |
| A timestamp service sent an answer that couldn’t be trusted | `request.signed`, `request.failed` or `request.waiting`, where `Details.timestamp_untrusted` isn’t empty | The service may have changed its certificate, or somebody may be changing its answers. Files may still be signed, with a timestamp from another service. See *When something goes wrong* |
| Your authority has revoked a signing certificate | `key.certificate_revoked` | Brigalow has turned the key off. Find out why straight away |
| A certificate was loaded, or a key can sign now | `key.certificate_imported`, `key.activated` | `Details.certificate` has the name, the issuer, the end date and the fingerprint. Nobody should do this without a ticket |
| An administrator decided that an entry a threat list took out doesn’t block a file any more | `threat.cleared` | It has the list, the entry and the reason. Check with whoever runs the list |
| A reviewer took back a rejection | `approval.mistaken` | The file can be sent again unchanged, and somebody has to decide again. Usually the wrong file. Look closer if the same person approves it afterwards |
| A reviewer had signed files checked again | `script.asked_again` | Nothing to worry about. `Details.files` is how many. It changes no signature and no decision |
| An author withdrew a request | `request.withdrawn` | Usually a typing mistake. Several from one person in a day are worth a look, because they may be testing what gets through |
| The rules set on the server changed | `settings.changed`, with `Details.was` that isn’t empty | Someone loosened what’s signed without a person, changed which groups give roles or who’s trusted to sign people in, or trusted another pipeline. Match it with a change you know about, even if it was put back a minute later |
| Brigalow moved to another copy of its database | `database.moved` | Only after a restore you know about. Everything after the entry in `Details.last_entry` is missing from Brigalow, and only the SIEM has it |
| Brigalow refused a request that had been changed | `request.failed`, with `Details.reason` equal to `record_changed` | Someone may have changed the database. Follow SOP 24 |
| A file used a particular technique | `script.scanned`, with the ATT&CK number in `Details.techniques` | For example, `T1685` is turning off security tools |
| No entries for a day | none | Brigalow or the feed may have stopped |

For Microsoft Sentinel, this search finds changes to keys, policies and access:

```kusto
Brigalow_CL
| where Action startswith "key." or Action startswith "access." or Action == "policy.created"
| project TimeGenerated, ActorName, Action, Subject, Details
```

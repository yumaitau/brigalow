# Solution Design 7 - Information it keeps

![The main records and how they connect](images/data-model.png)

*Figure 1. The main records and how they connect*

| Table | Holds | Can it change? |
|----|----|----|
| `organisations`, `projects` | Names and IDs | Add only. An operator can correct an organisation’s name, which is logged |
| `signing_keys` | Public key, certificates, state and purpose | State moves forward |
| `policies` | Signing rules | Never edited |
| `script_intakes` | The uploaded file, its fingerprint, scan report, verdict and ticket number, and where a program came from | State moves forward. The file can be erased once its period ends, but never changed |
| `script_readings` | What Brigalow read in each program or installer, for its page to show | Deleted with the file |
| `sign_requests` | Who asked, under which policy, and the signature | State moves forward |
| `approval_decisions` | Who, when, yes or no, and why | Add only |
| `changed_minds` | Who rejected a file they’d approved earlier, when and why | Add only |
| `retention_changes` | How long files are kept, who chose that and when it starts | Add only |
| `access` | Roles and file types given in Brigalow, and blocks | Yes, by administrators |
| `project_roles` | Roles that somebody has in one project only, who gave each one and when, and whether it came from a group | Yes, by administrators, and at sign-in |
| `people` | Names and sign-ins, to show on pages, and which of a policy’s directory groups they’re in | Updated at sign-in |
| `credentials` | Hashes of sessions and API tokens | Can be revoked. Sessions are deleted 30 days after they end |
| `audit_entries` | What was done, and by whom. The *Administrator Guide*, guide 5, says what’s left out | Add only |
| `event_feeds` | The last entry each SIEM accepted | Yes, by the feed |
| `outbox`, `mail_status` | Emails waiting to go, and whether sending works | Yes, by the scheduler |
| `webhook_outbox` | Messages that another system hasn’t got yet: IDs, the event, and how often each was tried | Yes, by the sender. A row goes once its message has arrived or been given up |
| `threat_feeds`, `indicators`, `techniques` | Each list, and how far it has got | Yes, as each list says |
| `script_observables` | The fingerprints of each file, and the addresses it mentions | Add only |
| `fingerprints` | The hash Windows works out for each file, for the block list. It’s kept after the file is erased | Add only |
| `late_matches` | Signed files that were listed later | Add only |
| `rechecks` | When each signed file was last checked again, what was found, and who read it | Yes, by the scheduler and by reviewers |
| `file_owners` | Who looks after a signed file, if an administrator gave it to somebody. Any other belongs to whoever sent it | Yes. The audit log keeps the old one |
| `review_periods` | How often owners are asked, who chose that and when | Add only |
| `still_needed` | Each time an owner said that a file is still needed, and why | Add only |
| `files_due` | The files to ask about now | Yes, every hour |
| `rate_limits` | Recent request counts | Yes, and old ones are cleared |

Some names say *script* because scripts came first. Those tables hold every kind of upload. A few tables aren’t listed: folders, files kept past their period, used request IDs, release windows, signed checkpoints, and records for the optional certificate authority.

**Keeping organisations apart.** Every table that holds an organisation’s data records which one it belongs to. The database itself enforces that, so a mistake in the code can’t show one organisation another’s data.

**Personal information.** Names, sign-in names, what people did and when. Scripts and programs may contain more, and Office files can contain anything that was in the document. Files are kept for good unless an administrator chooses a period on the **Retention** page. Then the file is deleted, and the record of what happened stays. Agree how long with your records team.

**Directory groups.** At sign-in, the sign-in service sends the list of somebody’s groups. Brigalow uses it to work out their roles, and then keeps only the groups that a signing policy names as approvers, or a policy that waits for a second administrator. It needs them to check again, before it signs, that whoever approved a file is still in the group. Without such a policy, no groups are kept. Each one is kept as the sign-in service’s issuer and the group’s ID or name. No page shows who’s in which group, and only people who can read the database itself can see it, or a backup of it. **Users** only says if a policy’s group has too few people. The list is replaced at every sign-in, and cleared when somebody is blocked. If they never sign in again and nobody blocks them, it stays with their name until somebody deletes their row.

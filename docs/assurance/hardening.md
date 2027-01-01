# Hardening guide

What to set before you rely on Brigalow, in the order it matters. Most of Brigalow's own protections can't be turned off, so this is about the choices that are yours. It answers ism-1798.

Each line says where the steps are. SOP numbers are in the [Standard Operating Procedures](../documents/Brigalow-Standard-Operating-Procedures.pdf).

## 1. People

| Set this | Why | Where |
| --- | --- | --- |
| Phishing-resistant multi-factor authentication for everyone who uses Brigalow, and no weaker method left on | An approver's account can get a file signed. Brigalow doesn't check how somebody signed in | Your identity provider. [Azure guide](../documents/source/azure/01-guide.md), "Protect sign-in" |
| Only managed computers can open it | The same | The same |
| At least two administrators and two approvers | Nobody can change their own access, or approve what they sent | **Users** |
| If teams mustn't see each other's files: nobody in a team has a role for the whole organisation | That role is wider, and wins | **Users**, above the people. *Administrator Guide*, guide 15 |
| Different people as administrator and key custodian | One person could otherwise make a key, a policy and an approver | **Users** says so if somebody is both |
| A second person for every policy and key: `--second-person on` | One stolen or careless account can't decide alone how things are signed. It needs two administrators and two key custodians. It's off until you choose it | *Administrator Guide*, guide 1 |
| Your protective marking: `--marking` | People see how to handle what's on the screen, on paper and in spreadsheets. It changes nothing else | *Administrator Guide*, guide 1 |
| Sessions lock after 15 minutes: `--lock-after 15` | An unlocked browser is somebody else's chance. A new site starts this way. One from before version 1.109 doesn't | *Administrator Guide*, guide 1 |
| Screens lock after 15 minutes too | A lock in Brigalow doesn't cover the rest of the computer | Group Policy or Intune |
| People who leave are blocked in Brigalow the same day | Taking them out of a group isn't enough | SOP 3, and SOP 26 for an administrator |

## 2. What gets signed

| Set this | Why | Where |
| --- | --- | --- |
| A person approves every script: `--without-review nothing` | Otherwise scripts that only read are signed by the checks alone. The Azure guide starts this way | [Azure setup](../guides/azure-setup.md), step 6 |
| Two approvals for risky files, if you have enough reviewers | One careless or stolen account isn't enough then | [Azure setup](../guides/azure-setup.md), step 8 |
| Timestamps on | Without them, every signature stops working when the certificate ends | Azure guide, "Add timestamps" |
| A second timestamp service, from another provider | If the only one is away, nothing that needs a timestamp can be signed | [Timestamp services](../guides/timestamps.md) |
| Your authority's list of revoked certificates: `--revocation-list` | Otherwise Brigalow goes on signing, and giving files out, after your authority has revoked its certificate. If the list can't be had, files wait, so your authority's web server has to be reliable | *Administrator Guide*, guide 4 |
| No active key for bare fingerprints, unless a build system needs it | Whoever makes the policy can leave out approval, and Brigalow never sees those files | **Keys** |
| Macros and programs off until you need them | Each needs reviewers with other skills | SOPs 19 and 20 |
| Builds use their own identity, and not API tokens | It lasts minutes, and can't be copied for later | [Pipelines](../guides/pipelines.md) |
| The branch a build signs from needs a second person's review | Whoever can change it can send files as that build | Your code host |
| Threat lists connected, and the sandbox image rebuilt every month | Both only know what was known that day | [Threat lists](../guides/threat-lists.md), SOP 12 |

## 3. Computers

**A signature does nothing until Windows checks it.**

| Set this | Why | Where |
| --- | --- | --- |
| App Control on every computer, tested in audit mode first | It's what stops unsigned and altered programs, and it restricts scripts | *Administrator Guide*, guide 9 |
| `AllSigned` by Group Policy, for Windows PowerShell and PowerShell 7 | Set on the computer itself, a few extra words on the command line get past it | The same |
| Office: only macros from trusted publishers, and only V3 signatures | App Control doesn't control macros | *Administrator Guide*, guide 10 |
| `EnableCertPaddingCheck` | Without it, Windows accepts a signed program with data added inside its signature | *Administrator Guide*, guide 9 |
| PowerShell 2.0 removed, and script logging on | Brigalow can't see what runs | Group Policy or Intune |

## 4. The installation

| Set this | Why | Where |
| --- | --- | --- |
| Brigalow closed to everyone except your own networks | Less to attack | `--allow`, or a private site. Azure guide, "If the site mustn't be on the internet" |
| **Owner** and **Contributor** on its resource group only when needed, and for a short time | Both can change what Brigalow runs | Privileged Identity Management in Entra ID |
| Alerts for changes to the vault's roles and network | That's how somebody would reach the key | Azure Monitor |
| Backups kept for 35 days, not 7 | The template keeps 7, **and puts that back each time you run `deploy --stage azure`** | Azure guide, "Changes you can make now" |
| Logs kept for a year, with no daily limit | With the limit on, Azure stops collecting for the rest of that day. **`deploy --stage azure` puts this back too** | The same |
| The private folder from the installation kept where only Azure operators can change it | It holds every setting | Azure guide, "Finish the installation" |
| A firewall that only allows [these connections](connections.md) | The template doesn't limit what goes out unless you ask it to | `--firewall`. Azure guide, "Send outbound traffic through your firewall". Written, but not deployed in Azure yet |

## 5. Watching it

| Set this | Why | Where |
| --- | --- | --- |
| The audit log sent to your SIEM | It's the only copy that Brigalow's operators can't change | [SIEM](../guides/siem.md) |
| Alerts for `settings.changed`, `policy.created`, `key.activated`, `access.changed`, `access.projects_changed`, `token_revoked` and your break glass account | One person can do each of these alone. With `--second-person on`, not the policy or the key | [Audit events](audit-events.md) |
| Email on | It tells every administrator about new approvers, policies, tokens and keys | [Email](../guides/email.md) |
| Somebody does the daily check, and samples approvals every quarter | Nothing else notices a careless reviewer | SOP 10. The *Solution Design* says what to sample, under "Risks" |

## 6. Before real use

Fill in the sign-off table in the Azure guide, "Get ready for production". It includes the one thing we can't do for you: **an independent security test of your own installation.**

## What you can't weaken

There's no setting for any of these: approving your own upload, skipping a block, exporting the signing key, falling back from the HSM to a software key, connecting to a SIEM without encryption, or approving several files at once.

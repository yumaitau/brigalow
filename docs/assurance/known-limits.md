# Known limits

What Brigalow 1.123 doesn't do, and what that means for you. None of these has a date.

## Access

- **No SAML.** Sign-in is OpenID Connect only. Entra ID and most other providers offer it.
- **No SCIM.** Brigalow hears about a change to a group when that person next signs in. Block people who leave in Brigalow itself (SOP 3).
- **Signing out of your identity provider somewhere else doesn't end the session in Brigalow.** It locks after 15 minutes, and ends after an hour.
- A site from before version 1.109 doesn't lock, sign people out everywhere or record addresses until you turn that on.
- **It doesn't check how somebody signed in.** Your identity provider has to require multi-factor authentication.
- **One person can do some things alone:** API tokens and roles need one administrator. So do policies, and keys need one key custodian, unless you turn on a second person for those two. Opening a release window for an offline key always takes one custodian. If email is on, every administrator hears about most of them.
- **Brigalow can't tell that two accounts belong to one person,** or who wrote a file that came from a build or through an API token.

- **Teams are only kept apart from people who have no role for the whole organisation.** **Users** lists the ones who have signed in, and the groups that give such a role. Brigalow can't know who else is in those groups, so look there as well. It doesn't take the roles away by itself. Somebody who leaves a group keeps what it gave until their session ends, within an hour, unless you sign them out.
- **Some things can't be hidden between teams.** Stopping a file stops every copy, so another team with the same file sees that. Somebody who can't stop their own file learns that there's another copy. They don't hear whose, where or why. Your SIEM and webhooks hear about every team ([the whole list](../documents/source/admin-guide/01-access.md#what-stays-visible-to-other-teams)).
- **An auditor in a team can't read the audit log,** because its entries don't say which project they're about. Nor can people in teams see threat lists, retention or email.
- **Several projects for uploads haven't been tried in Azure.** The tool can set up 30 besides the first one. We've tested it against a stand-in for Azure, and ran the server with the settings that it writes. Azure Artifact Signing is only for the first project.
- **With one project, a key that's off in the vault still keeps the site from starting.** With several, only that project stops, as long as another project has a key that signs files. A key for tests doesn't count. If nobody turns it on again within a day, its waiting files fail. Brigalow can take a few minutes to notice. Azure's documents don't say how the vault answers about a key that's off, so Brigalow knows both answers that we expect. We've tried them against a stand-in for the vault, and not in Azure. If the vault says it some other way, the site doesn't start, as before.
- **An email about a key that's off in the vault only goes once Brigalow notices.** It checks on startup, when a file needs the key, or when `/healthz` gets to it. Once it notices, administrators and key custodians get an email if email is set up, and `/healthz` still counts it under `keys_off`, so keep monitoring `/healthz` as well. Both only work for keys in Azure Key Vault. An HSM doesn't tell Brigalow that somebody turned a key off.
- **A wrong key name in settings that you write yourself looks like a deleted key.** With several projects, the server starts, and its log says that it's one of the two. A wrong version stops the start. The Azure tool writes both for you.
- **A project takes files once one of its policies for them is there.** Files that need one that's still missing then end as **Couldn't finish**. The **Scripts** page says so before anybody uploads.
- **Roles that a group gives in a project aren't in the audit log one by one.** It has the list of groups, each time the server starts with another one. Your sign-in service has who joined a group and when.
- **A file's project can't be changed.** Files from before you had teams stay in the project they were sent to.

- **GitHub and GitLab say whether a build's branch has any protection, and nothing more.** Brigalow can't see what the rules are, who can get around them, or since when. Azure DevOps doesn't say anything. A GitHub build that was trusted before version 1.121 isn't asked until you [add a line](../guides/pipelines.md#if-you-trusted-a-github-pipeline-before-version-1121).

## Audit log

- Somebody with the website's own database password could add an approval that nobody gave. The *Security* document has the details.
- It doesn't record pages that people open. Refused actions and failed sign-ins have a limit of 50 an hour each, and one entry says when there were more.
- Somebody who controls the database could rewrite all of it. Only a copy somewhere else shows that.

## Running it

- **One server.** If it stops, nobody can use the site until it's back. There's [a design](../decisions/0019-high-availability.md) for a second one, and none of it is built.
- **Without internet access, only the installation on your own servers works,** with Docker or Helm. [The steps](../guides/offline.md) have been tried with Docker and a software HSM, and not with a real HSM, on Kubernetes or between real networks.
- **No figures for a monitoring system,** apart from whether it's healthy.
- The template doesn't limit outgoing connections unless you choose `--firewall`, and the database's backups stay in one region.
- **The options for a production site on Azure have never been deployed:** the closed registry, private monitoring, the firewall route, the second copy of the database, and another team's workspace. One registry stays open to the internet whatever you choose, because Azure's sandboxes can't fetch from a closed one.
- **Webhook messages can come twice, late or out of order.** One that doesn't arrive is tried again for a day, and then given up. One that the other system refuses isn't tried again. If more than 5,000 wait, new ones are given up. A message can also be lost if the server stops in the moment between signing a file and saving the message. So nothing important should depend on a message alone ([guide](../guides/webhooks.md)).
- Heavy use by hundreds of people hasn't been tried.
- **Connecting to an HSM again has only been tried with a software HSM,** and with no maker's. If the HSM refuses the PIN, or a maker's library hangs, somebody has to restart Brigalow. If the HSM doesn't say why a login failed, Brigalow stops after five in a row. That's too many for an account that locks after three, if the library doesn't say when a PIN is wrong. It can also mean a restart by hand after a long outage. Some libraries answer the health check without asking the HSM, so `/healthz` can say `ok` until the next signature fails. [How it works](../operations.md#when-the-connection-to-an-hsm-is-lost).
- **With one timestamp service, signing stops when that service does.** You can [name up to four](../guides/timestamps.md), and Brigalow asks the next one. It doesn't try the others until it needs them, so it can't warn you that your second one has stopped working. `/healthz` doesn't check any of them. We've tried this with a test service, and not with two public ones.

## Cryptography and releases

- **Some things only use SHA-256.** A policy can use SHA-384 or SHA-512 for uploaded scripts, programs and installers, with an RSA key of your own. Everything else stays on SHA-256: Office macros, what a pipeline signs by its hash, build records, timestamps, the audit log, the fingerprints of files, and anything signed with an ECDSA key or Azure Artifact Signing. We've tried those two with a software key and a software HSM, and not yet with a key in Azure Key Vault or a maker's HSM. We haven't tried App Control with files signed that way either. **App Control's rules for who signed a file only work with RSA,** says Microsoft, so a certificate from an authority that uses elliptic curves needs a test first.
- **Signed build records don't work on Azure yet.** They need a key of their own, and the Azure deployment tool can't make one. They work where Brigalow makes its own keys ([guide](../guides/pipelines.md#signed-build-records-for-uploaded-files)).
- **No post-quantum algorithms.** There's [a plan](../decisions/0020-post-quantum.md) that depends on Microsoft, the HSM makers and certificate authorities.
- TLS 1.2 is still accepted.
- **It only checks whether its signing certificate was revoked if you give it your authority's list.** It can't ask an authority that only answers questions about one certificate at a time (OCSP), use an `ldap` address, or read a list that only has the latest changes or is signed with SHA-1. It doesn't check whether a timestamp service's certificate was revoked, or Azure Artifact Signing's. **It can't call back copies that people already have.** Windows can refuse those, if your computers check.
- **Releases aren't signed.** The steps to sign one and to check it are tested with a throwaway key, and nobody has a real one yet ([how](releases.md#where-a-signature-would-come-from)). You build from source, compare Git's code and one of ours by another route, and check every file against a list.

## Reading macros

- **The list of what a macro can do is a help, and not a check.** Fixed rules read the code and never run it. They can't see code that's put together while it runs, what a library, add-in or other program does, code in other files, anything that depends on what's in the cells, or what happens when somebody presses a button. "Not recognised, but still possible" means what it says: the rules know the usual ways, and there are others. Somebody has to read all of the code ([decision 0006](../decisions/0006-office-macros.md#what-the-code-can-do-in-plain-words)).
- The rules know Office's usual commands and the Windows parts that macros use most. An object that they don't know is listed as that, and then there's no list of what they didn't recognise. But a less common command of Word, Excel or PowerPoint can go unnoticed.
- Files with old Excel 4.0 macro sheets are refused, so there's no list for them.

## Handling information

- **No protective marking on emails, the API's answers, the SIEM feed, the audit log as `.jsonl`, or what the PowerShell tools save.** You can choose one for pages and spreadsheets. It's the same everywhere, and Brigalow can't mark one file higher than another.
- **It doesn't keep the metadata** that the Australian Government Recordkeeping Metadata Standard describes.
- Names and audit entries are kept for good, even after a file is deleted.

## Testing

- **No outside company has tested Brigalow's security.** If you arrange a test, start with the [scope](test-scope.md). The tests and reviews so far are our own, and some were done with AI.
- **No real staff have tried it,** and nobody who relies on a screen reader has. The [accessibility report](accessibility.md) lists what's only partly supported.
- Splunk, syslog, HTTPS feeds and real HSMs were tried with stand-ins.

There are more about files and checks in the *Solution Design*, under "Known limits", and in the *Security* document, under "Not tested".

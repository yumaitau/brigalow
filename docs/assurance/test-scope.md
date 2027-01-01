# Scope for an outside security test

For whoever arranges a penetration test of Brigalow, and for whoever does it. **No outside company has tested Brigalow yet, and none has been chosen.** This page says what there is to test, what we'd look at first, and what to agree before anybody starts.

It isn't permission to test anything. Test only an installation that you own, or whose owner has agreed in writing.

## What to decide first

| Question | Our suggestion |
| --- | --- |
| Which version | One published version, by its code ([checking a release](releases.md)). Don't change it during the test |
| Where | A separate installation with nothing real in it. Never the one that signs your files |
| How much the testers know | Everything. The source is public, so a test without it only wastes days |
| Which accounts | Two people for each role, in a test directory of your identity provider, and one with no role |
| Which certificates | A private authority made for the test. Nothing that a real computer trusts |
| Azure | Microsoft's [rules for testing](https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement) apply. They don't allow attacks that try to overload a service. **If somebody gets out of a sandbox into Azure's own systems, they have to stop at once and tell Microsoft** |
| What happens to what they find | Privately to the people named in the agreement, and to us as in the [security policy](../../SECURITY.md). Agree on a date before anybody publishes |
| A second look | Ask for a retest of whatever was fixed, in the same agreement |

## What can be reached

| Entry | Who can reach it | What's behind it |
| --- | --- | --- |
| The website and its API | Everyone your network lets in. Most of it needs a sign-in | Uploads, approvals, downloads, keys, policies, people |
| Starting and finishing a sign-in | Anyone who can open the site | The session |
| Signing in with a build's identity, an API token or the Azure CLI | Builds and scripts, if you've set them up | Uploading, and asking for signatures |
| An uploaded file | Anyone with the Submitter role, or a trusted build | Brigalow's own readers of scripts, Office files, programs and installers |
| The sandbox | Only Brigalow's network | It runs the uploaded script |
| Answers from other systems: threat lists, webhooks, checks, timestamps, the identity provider | Whoever controls those systems | The code that reads the answers |
| The database, the vault and the settings | Whoever runs the server | Everything except the signing key itself |

[Every connection](connections.md) has what goes out. The [threat model](../threat-model.md) has the boundaries between them.

## What matters most

Each of these would be a serious finding. They're in the order that we'd worry about them.

1. **Get a file signed that shouldn't be.** Without a check, without an approval that it needs, with a different file from the one that was approved, or with the portal's key and a fingerprint of your own.
2. **Approve your own file,** or make one person count as two.
3. **Get more power than you were given:** a role, a policy, a key that can sign, an API token that outlives its owner.
4. **Read or change another organisation's or person's files.**
5. **Hide code from the reviewer,** so that what Windows runs isn't what the page shows.
6. **Get out of the sandbox into Brigalow or your network,** or learn from it about another upload, the network or a password.
7. **Crash the server, or make it read for ever,** with one file.
8. **Change the audit log, or leave something out of it,** without the saved checkpoint or the SIEM's copy showing it.
9. **Use the signing key** in any way that Brigalow doesn't record.

The [checklist for reviewers](../security-review-checklist.md) goes further into each.

## What we already know

Don't spend days on these. They're in the [known limits](known-limits.md), or in the *Security* document, section 5:

- One administrator can give somebody a role, and make an API token. Policies and keys too, unless the site asks for a second person.
- Brigalow can't tell that two accounts belong to one person.
- Somebody who controls the database can rewrite all of the log. Only a copy elsewhere shows it.
- Somebody with the website's own database password could add an approval that nobody gave.
- It only checks whether its certificate was revoked if the site gives it the authority's list. That list usually comes over plain `http`. Somebody in between can hold back a new one until the last one runs out, and can stop signing.
- It's one server, so stopping it stops signing.

If you can turn one of them into something worse than it says here, that's a finding.

## What's out of scope

- Your identity provider, Azure itself, GitHub and the SIEM. Their owners have their own rules.
- Overloading the service on purpose, unless it's an installation of your own, outside Azure.
- Tricking staff, and getting into buildings.
- Anybody else's installation of Brigalow.

## What to give the testers

- this folder, the *Security* document and the *Solution Design*
- the source at the exact version, and the [release's list of checksums](releases.md)
- `deploy/azure`, or the [production reference](../../deploy/production/README.md) for Docker
- the accounts, and somebody to call when something breaks
- the [results of our own tests](../acceptance-tests.md), so they can look for what we missed

## What to ask for in the report

- the version and its code, the dates, and who did the work
- what they tried that didn't work, and what they had no time for
- each finding with the steps, what somebody could do with it, and how sure they are
- which findings are in Brigalow, and which in how your site is set up.

A test says what some people found in some days. It doesn't mean that a system is approved: your authorising officer decides that.

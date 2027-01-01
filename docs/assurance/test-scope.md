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

## Where each item on the checklist is tested

The numbers are the ones on the [checklist](../security-review-checklist.md). No single installation has everything on it, so there are three places. [How to build each one](review-environment.md).

- **A: a site on Azure,** set up the way we recommend.
- **B: our own test suite,** on the tester's computer. It makes its own databases, keys and sign-in service, and takes them away again. Testers can read it, change it and add to it.
- **C: a server of your own,** with Docker, and an HSM with nothing real in it. Only needed if you'll run Brigalow that way.

| | Checklist item | Target | Where | Our own tests to start from |
| --- | --- | --- | --- | --- |
| 1 | Keeping organisations apart | Every address of the website and API. The [store](../../crates/brigalow-store/src/lib.rs), the [database's rules](../../crates/brigalow-store/migrations), and its restricted login | B, or C with two organisations. The Azure tool only makes one | AT-TEN-01 |
| 2 | Signing in, builds' identities, tokens, sessions and pages | The [sign-in code](../../crates/brigalow-server/src/auth), [web protections](../../crates/brigalow-server/src/web.rs), and the log for anything secret | A for people. B for forged and odd identities, because its sign-in service can make them | AT-ID-01 to 10, AT-WEB-01, AT-OPS-01 |
| 3 | Approvals, release windows, and stopping half way | [Who may approve](../../crates/brigalow-core/src/approvals.rs), [saving a decision](../../crates/brigalow-store/src/approvals.rs), and [claiming a request](../../crates/brigalow-store/src/signing.rs) | A for uploads. B for release windows, limits and crashes | AT-APR-01 to 08, AT-REL-01 and 02, AT-SCR-15 |
| 4 | The HSM | The [PKCS #11 backend](../../crates/brigalow-crypto/src/pkcs11.rs), the [Key Vault backend](../../crates/brigalow-crypto/src/azure.rs), and the [module for other tools](../../crates/brigalow-pkcs11/src/ffi.rs) | A for Key Vault. C for your HSM. B only has a software one, which says nothing about a maker's device | AT-KEY-01 to 03, AT-INT-01 |
| 5 | Outside checks, webhooks and build records | [Checks](../../crates/brigalow-server/src/gates.rs), [webhooks](../../crates/brigalow-server/src/notifications.rs) and [build records](../attestation-v1.md) | B. A has webhooks too, if you turn them on. The Azure tool can't set up outside checks | AT-GATE-01 and 02, AT-ATT-01, AT-APR-05 |
| 6 | Certificates, and the private authority tool | [Loading a certificate](../../crates/brigalow-crypto/src/certificates.rs), [lists of revoked ones](../../crates/brigalow-crypto/src/revocation.rs), and [`brigalow-ca`](../private-ca.md) | A for loading and activating. B for the rest | AT-CERT-01 to 04, AT-CA-01 and 02 |
| 7 | The audit log and signed checkpoints | [How entries are linked](../../crates/brigalow-core/src/audit.rs), `brig audit verify`, and [`brigalow-audit`](../operations.md#signed-audit-checkpoints) | A for the log and the SIEM's copy. B for checkpoints, which the Azure tool doesn't set up | AT-AUD-01 and 02, AT-SIEM-01 |
| 8 | Too many requests, and a second server | [Budgets](../../crates/brigalow-store/src/rate_limit.rs), the [proxy's limits](../../deploy/production/nginx.conf), and the [Helm chart](../../deploy/helm/brigalow/templates/deployment.yaml), which refuses a second copy | B or C. **Never A:** Microsoft's rules don't allow it | AT-OPS-02 and 05, `scripts/test_helm.py` |
| 9 | The script portal | [Uploads](../../crates/brigalow-server/src/intake.rs), the [rules for a verdict](../../crates/brigalow-core/src/intake.rs), the [sandbox's rules](../../deploy/sandbox/analyse.ps1), and the portal's key | A | AT-SCR-02 to 05, 13, 17 to 19, 24 and 25 |
| 10 | The sandbox | The [container](../../deploy/sandbox/supervisor.py), and its [network rules on Azure](../../deploy/azure/main.bicep). The [Windows one](../decisions/0016-windows-sandbox.md), if you'll use it | A for the network and Azure's identity. B for the container alone | AT-SCR-06, AT-WIN-01 and 02 |
| 11 | Office files, programs and installers | The readers for [Office](../../crates/brigalow-crypto/src/office/mod.rs) and [programs](../../crates/brigalow-crypto/src/program/mod.rs), and what a reviewer sees | B first, because a file that stops the server is quicker to study there. Then A | AT-MAC-01 to 04, AT-PRG-01 to 05, `scripts/fuzz.py` |
| 12 | Azure permissions, and settings for other systems | The [templates](../../deploy/azure), who has which role, and the settings for the SIEM, email and threat lists | A | `deploy/azure/test_deploy.py`, AT-SIEM-01, AT-MAIL-01, AT-INTEL-01 |
| 13 | What Brigalow is built from | [Locked versions](../../Cargo.lock), the [workflows](../../.github/workflows), and [what comes with a version](releases.md) | On paper, from the source. No installation needed | The `dependencies`, `secrets` and `fuzz` jobs in [CI](../../.github/workflows/ci.yml) |
| 14 | Recovery, and the settings for each platform | [SOP 15](../documents/Brigalow-Standard-Operating-Procedures.pdf), [going back to a backup](../../deploy/production/README.md#back-up-and-restore), and the Helm chart | A for Azure. C for Docker and your HSM. The chart needs a cluster of your own, and we haven't tried it on one | AT-OPS-03 to 05, and 07 |

The [acceptance tests](../acceptance-tests.md) say what each code means. They show what we looked for. **The best findings will be in what they leave out.**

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

- the [evidence pack](evidence-pack.md), filled in for the exact version
- an [installation to test](review-environment.md), its accounts, and somebody to call when something breaks
- this page, with the questions at the top answered

## What to ask for in the report

- the version and its code, the dates, and who did the work
- what they tried that didn't work, and what they had no time for
- each finding with the steps, what somebody could do with it, and how sure they are
- which findings are in Brigalow, and which in how your site is set up.

## Keep track of what they find

[`findings-tracker.csv`](findings-tracker.csv) is an empty list with one made-up example. Copy it out of this folder first, and take the example out.

**Keep the filled-in list private.** It says how to get past Brigalow before anybody has fixed it. Never put it in a public repository, a public issue or an ordinary email. Send what's in Brigalow itself through the [security policy](../../SECURITY.md), and keep what's in your own set-up with your security team.

| Column | What to write |
| --- | --- |
| `id` | A number that never changes, such as `F-001` |
| `found_on`, `commit` | The date, and Git's code for the version that was tested |
| `place` | `A`, `B` or `C`, as above |
| `checklist_item` | The number from the checklist, or `none` if it isn't on there |
| `severity` | See the next table |
| `title` | One sentence that says what's wrong |
| `where` | The page, address, file or setting |
| `steps` | What to do to see it, and what should have happened. If that's long, say which private document has it |
| `what_somebody_could_do` | What they'd need first, and what they'd get |
| `belongs_to` | `Brigalow`, `our set-up`, or `somebody else` with a name |
| `owner` | One person, not a team |
| `status` | `new`, `confirmed`, `not a problem`, `fixing`, `fixed`, `retested` or `accepted` |
| `decision` | Why it's accepted or isn't a problem, who decided, and until when |
| `due` | The date you agreed |
| `fix` | The commit, version or change that fixes it |
| `retested_by`, `retested_on`, `retest_commit`, `retest_result` | Who looked again, when, on which version, and what they saw |

| Severity | In Brigalow that means |
| --- | --- |
| **Critical** | Somebody without the right role can get a file signed, use the signing key, or approve their own file |
| **High** | The same, but only with something they'd have to get first. Or reading another organisation's files, leaving the sandbox, or changing the log with nothing to show it |
| **Medium** | One of our protections fails, and another still holds. Or one file can stop the site |
| **Low** | It helps an attacker a little, or needs an administrator to help |
| **Note** | Nothing is wrong today, but it could be better |

These are our words, and not a standard. A tester may have a scale of their own. Keep theirs, and add ours only if it helps you to decide.

**Only somebody who didn't make the fix closes a finding,** after trying the steps again on the new version. Change `fixed` to `retested` then, and not before. We have no agreed times for fixing things yet ([responsibilities](responsibilities.md)), so agree on them before the test starts.

A test says what some people found in some days. It doesn't mean that a system is approved: your authorising officer decides that.

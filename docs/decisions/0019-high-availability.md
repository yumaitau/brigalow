# 0019: Carry on when a server or a zone fails

Date: 1 January 2027. Status: **proposed. None of this is built.** Brigalow runs as one server today.

## The problem

When the server stops, nobody can upload, approve, sign or download until it's back. Files that are already signed go on working. Azure restarts the server by itself, and we haven't measured how long that takes after a crash. With Docker, it took 1.3 seconds. A restored database took 7 to 9 minutes to make and check, and 5 and a half to 7 to move to, on a small test site.

An organisation that signs during an outage, or in an incident, may not be able to wait.

## What already works with more than one server

Two servers run side by side for a moment in every upgrade, so some of this is done:

- Sessions, approvals, requests, rate limits and the audit log are in PostgreSQL. Writing to the log takes a lock in the database, so its entries can't fork.
- Only one server can claim a signing request.
- A server writes down which files it's checking. If it stops, another one takes them over.
- Emails are claimed one at a time, so they aren't sent twice.

## What doesn't

| | What's wrong with two |
| --- | --- |
| Signing in | The start of a sign-in is kept in one server's memory. If the browser comes back to the other one, it has to start again |
| SIEM feeds | Both would send every entry. The number on each entry lets a SIEM drop the second, if it's set up to |
| Threat lists and the daily look at signed files | Both would do some of the same work. The times are in the database, but neither server claims a list or a file first |
| How many files are checked at once | Each server counts only its own, so two would ask Azure for twice as many sandboxes |
| The list of files somebody is reading | Each server knows only its own readers |
| Release windows for offline keys | Counted in the database, so this should hold. It hasn't been tried with two servers |

The database, the key vault and the identity provider can each stop Brigalow too. A second server helps with none of them.

### Where that is in the code

Line numbers are from commit `449056fd`, 1 January 2027.

**Things that stop a second server today**

| What | Where |
| --- | --- |
| A sign-in that's under way is in one server's memory | [`auth/mod.rs:100`](../../crates/brigalow-server/src/auth/mod.rs#L100), used in [`auth/oidc.rs:193`](../../crates/brigalow-server/src/auth/oidc.rs#L193) |
| The Azure template allows exactly one copy | [`app.bicep:59`](../../deploy/azure/app.bicep#L59) |
| The Helm chart refuses to install more than one | [`deployment.yaml:1`](../../deploy/helm/brigalow/templates/deployment.yaml#L1) |
| A server only starts if the database has exactly the changes it knows. So after an upgrade that changes the database, a waiting server of the old version can't start again | [`lib.rs:417`](../../crates/brigalow-store/src/lib.rs#L417) |
| No lease, and no number that only goes up. Nothing stops a server that was frozen from going on | Not in the code. The nearest is the mark on each signing request, [`signing.rs:36`](../../crates/brigalow-store/src/signing.rs#L36) |

**Things that go wrong, or are done twice, with two**

| What | Where |
| --- | --- |
| The SIEM feed reads its place, sends, and then saves its place. Nothing keeps a second server from doing the same meanwhile | [`feeds.rs:392`](../../crates/brigalow-server/src/feeds.rs#L392) |
| Threat lists. A server looks every 30 seconds which are due, and doesn't claim them | [`threats.rs:673`](../../crates/brigalow-server/src/threats.rs#L673) |
| The daily look at signed files. The same file can be read twice, and only one result is saved, unless the second finds something harmful | [`again.rs:89`](../../crates/brigalow-server/src/again.rs#L89) |
| Limits on checks, uploads, downloads and signing | [`intake.rs:122`](../../crates/brigalow-server/src/intake.rs#L122) to 137, and [`signing.rs:186`](../../crates/brigalow-server/src/signing.rs#L186) |
| Files that a reviewer asked to have read again, and who has a file open | [`intake.rs:142`](../../crates/brigalow-server/src/intake.rs#L142) and 145 |
| The lists of revoked certificates. Each server has its own copy, so one could refuse a certificate a little before the other | [`revocation.rs:106`](../../crates/brigalow-server/src/revocation.rs#L106) |
| Settings are files on each server. If the two differ, each start writes the change in the audit log | [`main.rs:200`](../../crates/brigalow-server/src/main.rs#L200), [`access.rs:383`](../../crates/brigalow-store/src/access.rs#L383) |

**Things that should hold with two.** They've only been tried for the moment when an upgrade has two servers running.

| What | Where |
| --- | --- |
| One lock for each organisation's log | [`lib.rs:327`](../../crates/brigalow-store/src/lib.rs#L327) |
| One server claims a signing request, and a key that was turned off is refused then | [`signing.rs:36`](../../crates/brigalow-store/src/signing.rs#L36) |
| Another server takes over files after two minutes | [`intake.rs:782`](../../crates/brigalow-store/src/intake.rs#L782) |
| Emails are claimed | [`mail.rs:81`](../../crates/brigalow-store/src/mail.rs#L81) |
| A release window's count changes under a lock | [`approvals.rs:245`](../../crates/brigalow-store/src/approvals.rs#L245) |

## Targets for the one server we have

**These are aims to start from, and not promises.** Nobody has measured them as a whole. Change them to what your organisation can live with, and measure them when you practise (SOP 15).

| What fails | What we've measured | Aim to be back in | Aim to lose no more than |
| --- | --- | --- | --- |
| The server | **With Docker, 1.3 seconds** after its process was killed, three times out of three on 2 January 2027. That was on GitHub's computer, with an empty database and a software HSM, and it's tested with every change (AT-OPS-10). On Azure, nothing. It restarts the server by itself | 15 minutes. After that, a person looks | Nothing that was saved |
| The connection to the vault | 28 seconds after it was back | 15 minutes after it's back | Nothing. Approved files wait up to 24 hours |
| The database is damaged or deleted | 13 to 16 minutes for the two steps, on a small site | 4 working hours, with the time to notice and decide | 15 minutes of work. Microsoft says [up to five minutes](https://learn.microsoft.com/en-us/azure/postgresql/backup-restore/concepts-backup-restore) for its backups, and we haven't checked that |
| The signing key is lost for good | Changing a key took under 20 minutes, with an authority that answered at once | However long your authority takes | Nothing. Signed files go on working if they have a timestamp |
| The whole region | Nothing. It hasn't been tried | Don't promise a time until you've practised | **Everything, with the template as it is.** With backups in a second region, Microsoft says up to an hour |

With Docker or Helm, the times depend on your own database and HSM. We've only tried a restore there with a few rows of test data.

## What we propose

### Step 1: a second copy of the database

Azure can keep a standby of PostgreSQL in another zone and switch to it by itself. Our template uses the smallest kind of database ([`main.bicep:265`](../../deploy/azure/main.bicep#L265)), and [Microsoft doesn't offer a standby for that kind](https://learn.microsoft.com/en-us/azure/postgresql/high-availability/concepts-high-availability). So this is a setting in the template, a larger database and a higher bill, with no change to Brigalow's code.

Brigalow already retries when the database goes away. What has to be tested is a switch in the middle of an approval and of a signature.

### Step 2: a second server that waits

Two servers run, in different zones. Azure only allows that in an environment that was made for it, and [that can't be changed later](https://learn.microsoft.com/en-us/azure/reliability/reliability-container-apps). Ours isn't ([`main.bicep:290`](../../deploy/azure/main.bicep#L290)), so an existing site needs a new one. One server works. The other waits, and answers "not ready", so nobody is sent to it.

- The working server holds a lease: one row in the database with its name, a number that only goes up, and an end time 15 seconds away. It renews the lease every 5 seconds.
- If the lease ends, the waiting server takes it with the next number.
- **Every background job, and every change to a request, checks the number in the same transaction.** A server that was only slow, and comes back to find a higher number, can't write anything. Without this check, two servers could both think they're the one.
- A server that can't renew stops accepting work before its lease ends, by its own clock that can't be set back.

Only one server works at a time, so most of the table above goes away.

**The number only protects the database.** A server that was frozen can still finish a call to the HSM, a webhook or a sandbox that it had started. So it also has to look at its lease just before each call to the HSM, and never sign if less than a few seconds are left. An extra signature that nobody saved isn't given out, but it's in the vault's own log.

**What people would still notice:**

- a sign-in that was under way has to start again
- files that were being checked wait two minutes today before another server takes them, and requests that were being signed wait ten. An upload then gets another try. **Any other request fails.** A server that takes the lease should take these over at once
- a webhook message that was being sent can come twice, up to five minutes later.

**Not solved yet: sending people to the right server.** On Azure, a server that always says "not ready" blocks every upgrade. Azure only retires the old version when the new one is ready, and the new one can't be ready until the old one gives up its lease. The design needs a way to hand the lease over during an upgrade, and something other than readiness to choose where people go. Azure's front door for the site can't do that for us as it's set up now. This has to be tried before anything else is built.

**What we'd aim for:** back within a minute after a server or a zone fails, with nothing lost that was saved. That's an aim. It has to be measured before anybody writes it down as a promise.

### Not now: two servers that both work

It needs every row in the table to be solved, and it's for load. We haven't seen a site that one server can't serve, and hundreds of people at once hasn't been tried.

### Another region

A zone is one building, or a few. For a whole region, SOP 15 makes a new site. That loses everything unless the database's backups are kept in a second region, which can only be chosen when the database is made. Azure copies a vault to a paired region in the same country or area, and signing can go on there once Microsoft has switched over. We can't choose when, and haven't tried it. A backup of the vault can also be restored in the same subscription and area. **That's a plan to practise, and not something that should happen by itself.**

## How we'd test it

1. Stop the working server at every step of an upload, an approval and a signature. Each file ends up signed once or not at all, and the log has no gap.
2. Freeze it for longer than its lease, then let it go on. Its next write is refused.
3. Cut it off from the database, and then from the key vault only.
4. Switch the database to its standby during each of the same steps.
5. Upgrade, and go back, with both servers running.
6. Leave both running for a week, and compare the SIEM's copy of the log with Brigalow's.

## What it costs

A second server, a larger database with a standby, a new environment for an existing site, and a person who understands all three. An organisation that can wait for the times above should go on with one server.

## Until then

**Brigalow isn't highly available, and nothing on this page makes it so.** [Operations](../assurance/operations.md#when-something-fails) says what stops, for how long, and what's lost.

# 0019: Carry on when a server or a zone fails

Date: 1 January 2027. Status: **proposed. None of this is built.** Brigalow runs as one server today.

## The problem

When the server stops, nobody can upload, approve, sign or download until it's back. Files that are already signed go on working. Azure restarts the server by itself, and we haven't measured how long that takes after a crash. A restored database took 7 to 8 minutes to make and 5 and a half to move to, on a small test site.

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
| Threat lists and the daily look at signed files | Both would do all of the work |
| How many files are checked at once | Each server counts only its own, so two would ask Azure for twice as many sandboxes |
| The list of files somebody is reading | Each server knows only its own readers |
| Messages to webhooks | They wait in one server's memory. If it stops, they're lost, as they are today |
| Release windows for offline keys | Counted in the database, so this should hold. It hasn't been tried with two servers |

The database, the key vault and the identity provider can each stop Brigalow too. A second server helps with none of them.

## What we propose

### Step 1: a second copy of the database

Azure can keep a standby of PostgreSQL in another zone and switch to it by itself. Our template uses the smallest kind of database, which can't do that. So this is a setting in the template, a larger database and a higher bill, with no change to Brigalow's code.

Brigalow already retries when the database goes away. What has to be tested is a switch in the middle of an approval and of a signature.

### Step 2: a second server that waits

Two servers run, in different zones. Azure only allows that in an environment that was made for it, and ours isn't, so an existing site needs a new one. One server works. The other waits, and answers "not ready", so nobody is sent to it.

- The working server holds a lease: one row in the database with its name, a number that only goes up, and an end time 15 seconds away. It renews the lease every 5 seconds.
- If the lease ends, the waiting server takes it with the next number.
- **Every background job, and every change to a request, checks the number in the same transaction.** A server that was only slow, and comes back to find a higher number, can't write anything. Without this check, two servers could both think they're the one.
- A server that can't renew stops accepting work before its lease ends, by its own clock that can't be set back.

Only one server works at a time, so most of the table above goes away.

**The number only protects the database.** A server that was frozen can still finish a call to the HSM, a webhook or a sandbox that it had started. So it also has to look at its lease just before each call to the HSM, and never sign if less than a few seconds are left. An extra signature that nobody saved isn't given out, but it's in the vault's own log.

**What people would still notice:**

- a sign-in that was under way has to start again
- files that were being checked wait two minutes today before another server takes them, and requests that were being signed wait ten. An upload then gets another try. **Any other request fails.** A server that takes the lease should take these over at once
- messages that were waiting for a webhook are gone.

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

A second server, a larger database with a standby, a new environment for an existing site, and a person who understands all three. An organisation that can wait ten minutes should go on with one server.

## Until then

[Operations](../assurance/operations.md#when-something-fails) says what stops, for how long, and what's lost.

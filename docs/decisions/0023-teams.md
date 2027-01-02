# 0023: Roles in one project

Status: accepted. Date: 2 January 2027.

## The problem

A role counted for the whole organisation. An approver in Payroll could read and sign every script that Finance sent, and everybody who could see one team's files saw them all. Large agencies have teams that may not know about each other's work.

## Decision

1. **Somebody can have a role in one project:** Submitter, Approver, Auditor or Project administrator. An administrator gives out the roles, and a key custodian has to see everything that a key signed, so neither fits in one project. A role for the whole organisation goes on meaning what it always did.
2. **The database keeps people to their projects, and not only the pages.** Each transaction says how far it reaches. A rule on every table with files in it leaves out the rest, so a page that forgets to check shows nothing instead of too much. Each connection starts at nothing.
3. **Safety questions are always about the whole organisation.** A row that's left out looks exactly like one that isn't there. So "has anybody stopped these bytes?" would quietly answer no. Those questions can only be asked in a way that says why, and the compiler refuses them for somebody who's limited. A test lists where each is used.
4. **These roles have a table of their own.** An older version would read "approver" in the usual place and show that person everything. For the same reason, a file remembers only that its sender could send it, and a session remembers nothing about projects. Each request reads the roles again, so a role that's gone is gone at once.
5. **An approval needs the role in the file's own project,** or for the whole organisation, when it's given and again just before signing. Nobody approves their own, as before.
6. **Whatever isn't theirs isn't there.** The answer is the same as for something that never existed. Nobody hears who else has the same file, who sent it, or why it was stopped. They hear that an administrator knows more.
7. **The audit log, the SIEM, threat lists, retention and the block list stay closed to people who only have roles in projects.** An entry doesn't say which project it's about, and a block list with files missing would look complete.
8. **Each kind of email has a rule for who may get it.** The database can't help there: one job writes everybody's email and sees everything.

9. **The wider role wins, and Brigalow says so instead of deciding.** Giving somebody a role in one project takes nothing away. The page says in words what their roles come to. **Users** lists who still sees every project, because taking those roles away is the step that protects. Brigalow only knows people who have signed in, so the page also names every group that gives such a role, and says that everybody in it will see the same.
10. **Groups give these roles through a list of their own,** `group_projects`, and never through `group_roles`. An older version would read an entry there as a role for everything. It doesn't know the new list, and refuses to start with it.
11. **A group can't be in both lists.** The server doesn't start. Somebody who moves a group to a team and forgets the old line would otherwise have changed nothing, and would think that they had.
12. **A project in the list that doesn't exist only gives nobody a role.** It can be made after the server starts, so that's a warning on **Users** and in the log, and no reason to stop.
13. **Only administrators and auditors for the whole organisation read in a list why an identical file was stopped.** Everybody else finds the reason on the file's page, if they can open the file it was said about.
14. **A project that can't sign yet takes no files.** Until its key and policies are there, an upload is refused at once, with who has to do what. Keeping it until the project is ready would mean holding files for days under rules that nobody has written yet. Taking it and failing later, as before, cost people a check and sometimes an approval. A build sends its files again at its next run. If only some kinds can be signed, files are taken and the page says which can't.
15. **One project's key can't stop the others.** If a key is off in the vault, or deleted there, the server starts when another project has one that signs files. A key for tests doesn't count, on or off. `/healthz` goes by the same rule, so a site that couldn't start again never says that it's well. Only an answer that says so counts as off. If the vault has the key and not the version, that stops the start: a version can't be deleted by itself, so the settings are wrong. A name that isn't there can be either, and the log says both. A vault that doesn't answer, refuses for another reason or has the wrong kind of key stops the start, as before. Nothing is signed with another key instead, and the key is checked in full before it's used again. Once Brigalow notices, administrators and key custodians for the whole organisation get an email if email is on; people who only have roles in projects never do.
16. **A site with one project is as strict as it was.** With its only key off there's nothing to open for, and a start that fails is noticed at once. On Azure, the old copy keeps running meanwhile. Keys count by the project they have in the vault, so Artifact Signing in another project doesn't change this.
17. **What somebody said about a file is for people who can open that file, when they read it.** That's asked each time, for a page, a list, a spreadsheet, an email and what a search matches. Somebody who downloaded a file and has left still has to hear that it was stopped. They don't hear who did it or why.

## What we chose between

| Question | Chosen | Why not the other way |
|---|---|---|
| Where to keep people to their projects | A second setting for each transaction, and a second rule on 19 tables | **Views** would mean changing 157 functions, and an older server would break when it lost the right to read the tables. **A second database role** is the same with two sets of rights to keep alike |
| Take the wider role away when a narrower one is given | No | An administrator who gives Auditor in Payroll to the head of security would cut them off from everything else. Saying who still sees everything is honest, and undoes nothing |
| One page for teams | No. A team is a project, and roles are on **Users** | A second place to change access is a second place to forget |
| Save both kinds of role at once | Yes, in one transaction | Somebody who moves to a team would have both, or neither, if the second half failed |
| Show the audit log to auditors in teams | Not yet | An entry has no project. A table beside the log could say which, without touching the chain |
| Groups as approvers in a policy | Yes, in 1.123 | A policy can name one or more directory groups (each with the sign-in service it's from), so different policies in one project can go to different groups of reviewers. Members still need the Approver role in the project or for the whole organisation |
| Handing over a file gives access to just that one | Not yet | It would change decision 0022 |

## How it works

`store.acting_for(person)` is limited, and `store.whole(organisation, why)` isn't. See [reach.rs](../../crates/brigalow-store/src/reach.rs) and migration 0043.

Another role never takes anything away. Somebody with both kinds sees what the wider one gives, and can do there whatever it lets them. With only Submitter or Key custodian for the whole organisation, they see every request that isn't about an uploaded file, as anybody with such a role does. Of the files, they see their own and the ones in projects where they can see what others sent.

There's one exception, and it's older than teams: a key custodian never uploads or approves, whatever else they have and wherever they have it. Nobody should both look after a key and decide what it signs.

A file always shows to whoever sent it, also after they've changed teams.

## Limits

- **The row of each copy has who stopped the other one, and why.** The database can't leave out part of a row, so the program does, wherever it shows one or searches them. Anything new that reads `rechecks.read_by` or `stopped_reason` has to ask about `copied_from` first. Keeping the words only with the file they're about would be safer, and changes every query that reads them.
- Somebody can tell that another team has the same file, when they try to stop their own copy and can't, or when theirs is stopped with the other. A stop that left out the other copies would be worse: computers can't refuse one and run another.
- Keys, policies and project names have no rule in the database. The program checks those, because it reads "no row" as "this key is off".
- People with only Submitter for the whole organisation are limited by the program alone, as before.
- The webhook and the SIEM hear about every project.
- Somebody can notice that another person is searching for code, because one search runs at a time.
- **That an identical copy exists can't be hidden.** A stop has to cover every copy, or the other one stays in use. So somebody who isn't allowed to stop them all has to be told no. They hear nothing about whose it is, where it is or what it's called.
- Roles from a group count until the next sign-in, which is within an hour.
- While an older server still runs on the same database, nobody should have such a role. It would fail files that a team's approver approved, turn those people away at sign-in, and put the reason for a stop in emails to other projects.
- On Azure, each further project comes from a file (`deploy.py --projects`). The tool makes its key, because only whoever runs Azure can. People still make the project and the policies on the website. A project that goes missing from the file stops the run, like any other option.

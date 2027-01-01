# 0022: Who looks after a signed file, and for how long

Status: accepted. Date: 1 January 2027.

## The problem

Whoever uploaded a file was the only one who heard about it later. When they left, nobody did, and taking over meant sending every file again. An approval also never ended, so nobody asked whether a file was still needed.

## Decision

1. **Every signed file has an owner.** At first it's whoever sent it. Only files that were handed over have a row of their own, so an upgrade fills in nothing and changes nothing.
2. **A file from a build or an API token has no owner.** There's no person to ask. Naming whoever made the token would be a guess: they may have made it for another team.
3. **Only an administrator hands files over,** and only to somebody who can open them already. Owning a file gives nobody more access. So a person who only uploads can't take over somebody else's files. They send them once themselves, as before. An auditor can't be an owner, because they'd be checking their own answers.
4. **Who uploaded and who approved a file never changes.** Each handover is in the audit log, with the old and the new owner.
5. **Owning a file doesn't stop anybody from approving its next version.** The rule separates whoever sends a change from whoever reads it. An owner who didn't send it had no part in the change, and knows best what the file is for. If they did send it, the usual rule stops them.
6. **An owner can stop the file.** They're asked whether it's needed, so they have to be able to act on a no. It only takes something away. Every copy has to be theirs to stop, as for an uploader ([0012](0012-stopping-one-file.md)).
7. **An organisation can have owners asked again every 1 to 36 months.** It's off by default. It counts from the signature, or from the last answer.
8. **Files from before it was turned on are spread over the first period.** Each is due a whole number of periods after it was signed: the first one that's at least two weeks after the setting was turned on. So nothing is due at once, and a site with thousands of files doesn't get them all on one day. Files that were signed on one day stay together.
9. **Nothing is ever stopped because a date has passed.** A forgotten email mustn't break a department's script. An overdue file is shown to administrators and auditors instead.
10. **Each file gets its own answer, with a reason.** There's no button for all of them, and none for a folder or a group either. Files that came together can be used by different people, and the one that nobody needs is easy to miss in a group. Emails are grouped, and answers aren't.
11. **A change of period needs no wait and no second person.** Those are there for deleting files, which can't be undone. Nothing is lost here, and it can be changed back. A shorter period still leaves everybody two weeks.

## How it works

Once an hour, Brigalow lists the files to ask about: due within two weeks, or overdue. Pages and emails read that list, so none of them reads every signed file. What can change in between is checked each time: a file that was stopped, is on a threat list, or whose key is off isn't shown, and an answer takes a file off the list at once.

Only the newest version that can be used is on it, by the same rules as everywhere else: the same name in the same project, and the same place if both came in folders. So if two teams use one name for different files, only the newest of them is asked about.

Files are due at the end of a day in UTC. Without that, files signed at different hours of one day would each need an email.

The list changes a few hundred files at a time, because signing waits for the same lock. So does a handover.

## Limits

- **It reminds and records. It doesn't enforce anything,** and can't tell whether an answer is true.
- It doesn't know where a file is used. `Get-SigningReport.ps1` finds copies on a share.
- A newer version can show up to an hour late.

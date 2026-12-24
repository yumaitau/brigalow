# 0008: Deleting old files

Status: accepted. Built, and off until an administrator chooses a period. Date: 24 December 2026.

## Decision

An administrator can choose how many days Brigalow keeps the files people upload, on the **Retention** page. There's one period for signed files and one for files that weren't signed.

1. **Nothing is deleted until someone chooses.** An upgrade never deletes anything by itself.
2. **Only the file goes.** That's the upload, and what was read in a program. Brigalow makes the signed copy from the upload, so it goes too. The record stays: name, size, hash, who uploaded and decided, the reasons and the findings.
3. **The audit log is never deleted.** Each deleted file adds an entry, so there's a record of the disposal.
4. **Days count from when the file was signed, blocked, rejected or closed.** A file that waited a week for a reviewer still gets its whole period.
5. **Anything still being checked, reviewed or signed is never deleted,** however old it is.
6. **A change waits 24 hours, and every administrator is emailed.** That leaves time to stop a mistake, or someone who has taken over an account and wants evidence gone. Going back to keeping files for good works straight away.
7. **The database enforces all of this.** The website's login can't change a file. It can only erase one, and a trigger refuses unless the latest choice has started and the file is past its period. It also can't choose when a change starts.

The shortest period is 7 days.

## What this doesn't do

- **It doesn't remove files from backups.** They still have it until they expire, which is 7 days with our Azure template.
- **It doesn't shrink the database.** Postgres reuses the space for new files, so storage stops growing but doesn't go down.
- **It doesn't delete findings or addresses.** A finding can quote part of a command, and the addresses in a file are kept so a threat list can still match it.
- **There's no hold for a single file.** To keep one for an investigation, download it first, or stop deletion for everything.

## Alternatives

- **A setting in the server's configuration.** Fewer people could change it, but records teams would have to ask for a deployment, and nobody could see it in the app.
- **Delete the whole record.** Then nobody could tell why something had been signed.

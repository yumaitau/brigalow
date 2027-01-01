# 0009: Sending a whole folder

Status: accepted. Built, and on wherever the portal is. Date: 25 December 2026. Sending without a browser was added later that day.

## Decision

Someone with the Submitter role can send a whole folder of scripts, and Office files if they're turned on. The browser sends the files one at a time, and one page shows what happened to each.

1. **A folder never decides anything.** Each file is checked, decided and signed by itself, exactly like a single upload. There's no way to approve several at once.
2. **Identical files are reviewed once.** If two files in a folder have the same name and contents, they share one upload. That's one decision about one file, not a decision about several.
3. **Nothing is left out silently.** Files that can run something but that Brigalow doesn't sign, such as `.bat`, `.vbs` and `.xls`, are listed with a reason. So are Access, Outlook, Visio, Project and Python files, without saying that one has macros, because nobody has looked. Only their names are sent. So is a file that's too big, already signed or couldn't be read.
4. **A folder that stopped part way says so.** Brigalow knows how many files the browser set out to send, and doesn't call a folder finished until it got to the end.
5. **Sending it again is safe.** Only files that are new, changed, were left out or couldn't be finished are sent. A file that's still being checked or reviewed can't be replaced, so a reviewer is never asked about something that's no longer there. A signed file is never replaced by a reason for leaving one out.
6. **A folder waits behind people.** Its files use at most two thirds of the places for checking, and leave its owner room to upload something urgent.
7. **One email a day, not one for each file.** Reviewers get one message a day about a folder, and another before the first file closes. Its owner gets one when it's finished.
8. **The originals are never touched.** Signed copies come back as `.zip` files with the same folders inside.
9. **The same rules without a browser.** An API token or a build system can send a folder too. It belongs to that token, which can't approve anything or see anyone else's. [`Send-ForSigning.ps1`](../guides/send-a-folder.md) uses this. It's a script people can read, not a program to install.

## Limits

A folder can have 1,000 files of up to 20 MB each. Bigger ones can be sent a part at a time. Programs and installers are listed but not sent, because each one needs its own note on where it came from.

## What this doesn't do

- **It doesn't search computers.** Someone has to choose each folder. [The signing report](../guides/signing-report.md) helps them find what isn't signed.
- **It isn't fast.** Each file has a new sandbox to itself, which takes about a minute. On Azure, four files from folders are checked at once. Azure's own limit is about 300 checks an hour.
- **It can't tell whether an existing signature is good.** It says the file is already signed, and to check it in Windows.

## Alternatives

- **One big upload.** Simpler, but one failure loses everything, and it needs a lot of memory.
- **A tool to install.** It could run unattended and watch shares by itself, but someone would have to install and trust it, and give it a password that never ends. The script does most of this with a token that lasts 30 days at most.

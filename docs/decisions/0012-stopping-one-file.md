# 0012: Stopping one signed file

Status: accepted. Date: 26 December 2026.

## The problem

A signed file keeps working wherever it is. Until now, the only sure way to stop a bad one was to stop trusting the certificate, and that stops everything else signed with it. Brigalow couldn't withdraw one file either, unless a daily check had already flagged it.

## Decision

1. **Any signed file can be stopped,** whoever approved it. An administrator, one of the project's reviewers, or whoever uploaded it gives a reason. Nobody can download it after that, and it can't be undone. Someone can stop their own file, because that only takes something away.
2. **A stop is about the file, not one upload of it.** It stops every signed copy, and Brigalow won't sign the same file again, because Windows can't refuse one copy and allow another. Only someone who can stop every copy can stop any. So one developer can't stop a file that someone else has had signed too.
3. **If malware turns up later in a file someone stopped,** administrators and the uploader still hear about it.
4. **Brigalow makes a block list for App Control.** It names every signed file that's now blocked: ones a person stopped, ones a daily check found something harmful in, and ones on a threat list.

The list is a policy of its own. It allows everything except those files, which is [how Microsoft says to do it](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/create-appcontrol-deny-policy). Windows runs a file only if every policy allows it, so the list can sit beside the policy a computer already has. Its ID stays the same and its version goes up, so a new list replaces the old one.

Each file is on the list by its own hash, which Windows works out without the signature. That isn't what the signing key signs, so Brigalow keeps it separately. It works it out when a file is uploaded, and it's kept after the file is deleted.

## Limits

- **Scripts are restricted, not stopped.** That's all App Control does to a script. Delete the copies too. Programs and installers are refused.
- **A list with a script on it also restricts what people type into PowerShell.** Computers that already use App Control for scripts usually do that now. A list with only programs on it doesn't.
- **It can't stop Office files.** App Control doesn't look at them.
- **A file stopped by mistake stays stopped.** Changing a script, even a comment, makes it a new file. Nobody can do that to a supplier's program, so read the warning before you stop one.
- **Someone could change a file to get round it.** That breaks the signature, so a computer that insists on signatures refuses it anyway.
- It needs Windows 10 version 1903, Windows Server 2022, or later. Group Policy can't send it out. Intune can.

[What we tested](../proof/block-list/README.md)

## The same code again (added in 1.87)

A block on one file's fingerprint ends when someone adds an empty line. The changed file then went through as if it were new. If the checks found nothing risky in it, no person saw it at all.

- **All of a stopped file's code in a new one means a person decides.** Brigalow compares lines of code, without spaces, capitals or comments. One or two ordinary lines aren't enough, unless there's little else in the new file. Nor is a stopped file with nothing in it but the lines most scripts start with, such as `Set-StrictMode` and `param(`. We tried the rule on 951 different real scripts, as if each had been stopped. 63 matched another file, and in all but one it was a version of the same thing. A script made only of such lines would have matched 45 of them. It compares with the last 100 stopped scripts and Office files that it still has, up to 256 KB each.
- **An exact copy of an older version, sent after a newer one was signed, goes to a person too.** Otherwise anyone could quietly make the old version the newest again.
- **A person is asked about each exact file once.** Builds often send files that haven't changed. After someone who's been told approves one, it's asked about again only if something newer has been signed, or stopped, since. A build also isn't asked about its own file just because somebody else has one with the same name.
- **Whoever sent the file isn't told whose the other one was, what it was called or why it was stopped.** It may be somebody else's, in another project. Reviewers see all of that in a box of their own.
- **A signed file's page points out its other versions,** because stopping one doesn't stop them.

**We didn't block near copies.** A fixed version shares most of its code with the bad one, so a block would stop the fix. And rewriting one line gets past any comparison like this. It's there to remind a reviewer of what somebody already found out. It isn't a security boundary.

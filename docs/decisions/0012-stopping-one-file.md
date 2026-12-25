# 0012: Stopping one signed file

Status: accepted. Date: 26 December 2026.

## The problem

A signed file keeps working wherever it is. Until now, the only sure way to stop a bad one was to stop trusting the certificate, and that stops everything else signed with it. Brigalow couldn't withdraw one file either, unless a daily check had already flagged it.

## Decision

1. **Any signed file can be stopped,** whoever approved it. An administrator, one of the project's reviewers, or whoever uploaded it gives a reason. Nobody can download it after that, and it can't be undone. Uploading it again starts afresh. Someone can stop their own file, because that only takes something away.
2. **Brigalow makes a block list for App Control.** It names every signed file that's now blocked: ones a person stopped, ones a daily check found something harmful in, and ones on a threat list.

The list is a policy of its own. It allows everything except those files, which is [how Microsoft says to do it](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/design/create-appcontrol-deny-policy). Windows runs a file only if every policy allows it, so the list can sit beside the policy a computer already has. Its ID stays the same and its version goes up, so a new list replaces the old one.

## Limits

- **Scripts are restricted, not stopped.** That's all App Control does to a script. Delete the copies too.
- **A list with a script on it also restricts what people type into PowerShell.** Computers that already use App Control for scripts usually do that now. A list with only programs on it doesn't.
- **It can't stop Office files.** App Control doesn't look at them.
- **Someone could change a file to get round it.** That breaks the signature, so a computer that insists on signatures refuses it anyway.
- It needs Windows 10 version 1903, Windows Server 2022, or later. Group Policy can't send it out. Intune can.

[What we tested](../proof/block-list/README.md)

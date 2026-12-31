# Test Evidence 3 - What happened in Brigalow

The pictures here show Brigalow as it looked during these tests. It has looked different since version 1.105, and does the same.

## 3.1 Getting access

Each person signed in with their own password and authenticator code. At first, Brigalow let nobody in except Priya.

![Kim has signed in, but nobody has given them a role](images/windows-lab-no-access.png)

*Figure 1. Kim has signed in, but nobody has given them a role*

Priya gave Sam, Alex and Morgan a role each. It applied the next time they opened Brigalow.

![Priya gives Sam the Submitter role, and chooses which types of file Sam can upload](images/windows-lab-give-access.png)

*Figure 2. Priya gives Sam the Submitter role, and chooses which types of file Sam can upload*

## 3.2 Uploading and deciding

Sam uploaded eight different files. The first six had their results in under three minutes.

| File | What it is | Result |
|----|----|----|
| `Get-LargeFiles.ps1` | A script that only reads | Signed by itself after a minute |
| `Restart-PrintService.ps1` | A script that restarts a service | Alex approved it |
| `Remove-OldLogs.ps1` | A script that deletes files | Alex rejected it. Sam fixed it, and Alex approved the new one |
| `Get-Update.ps1` | A script that downloads code and runs it | **Blocked** |
| `Monthly-Figures.xlsm` | A workbook with a macro and a form | Alex approved its macros |
| `LabelPrinter.exe` | A program | Alex approved it |
| `LabelPrinter-Setup.msi` | An installer for that program | Alex approved it |
| `Printer-Helper.msi` | An installer that starts PowerShell with a hidden command | **Blocked** |

![Sam says where a program came from. Brigalow won’t accept it without that](images/windows-lab-upload-program.png)

*Figure 3. Sam says where a program came from. Brigalow won’t accept it without that*

![Alex reviews the program](images/windows-lab-review-program.png)

*Figure 4. Alex reviews the program*

![Alex rejects a script and says why](images/windows-lab-reject-with-reason.png)

*Figure 5. Alex rejects a script and says why*

![Sam sees the reason, who gave it and what to do next](images/windows-lab-author-sees-reason.png)

*Figure 6. Sam sees the reason, who gave it and what to do next*

![Brigalow blocks an installer, and names the command that caused it](images/windows-lab-blocked-installer.png)

*Figure 7. Brigalow blocks an installer, and names the command that caused it*

![Sam’s uploads after the second round](images/windows-lab-results.png)

*Figure 8. Sam’s uploads after the second round*

## 3.3 Staying in their own lane

| Who | Tried to | Result |
|----|----|----|
| Sam, submitter | Open the users, audit log, Sentinel and threat list pages | Refused |
| Morgan, auditor | Approve or reject a file | There’s no button |
| Morgan, auditor | Open the users page | Refused |
| Kim, no role | Get in | Refused |
| Sam, after Priya blocked them | Sign in again | Refused |

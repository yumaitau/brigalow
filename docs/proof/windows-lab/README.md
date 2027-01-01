# Windows test with five computers and five test accounts

On 24 December 2026 we built a small Windows network in Azure and used Brigalow the way a department would. Five made-up people had their own accounts. We ran those accounts ourselves, mostly with scripts, to upload, review, sign, share and run real files. The computers and the results are real. **This isn't evidence of how real people get on with it.** Everything was signed by the Azure test site with its HSM key. The network and accounts have since been deleted.

**It worked from start to finish.** Signed files ran. With the right Windows settings, unsigned and altered ones didn't. `results.json` has every result.

| Computer | Used for | Person |
| --- | --- | --- |
| DC01 | Domain controller. Sends the settings to the others by Group Policy | |
| FS01 | File server, with App Control on | Priya, administrator |
| WS01 | Making files, with Office 2024 | Sam, submitter |
| WS02 | Reviewing | Alex, approver |
| WS03 | Using the files, with Office 2024 and App Control on | Kim, who has no access to Brigalow |

Morgan, the auditor, used a private window on FS01. All five computers ran Windows Server 2025, with Windows PowerShell 5.1.

## In Brigalow

| File | What happened |
| --- | --- |
| `Get-LargeFiles.ps1` | Passed every check and was signed by itself |
| `Restart-PrintService.ps1` | Alex approved it |
| `Remove-OldLogs.ps1` | Alex rejected it with a reason. Sam fixed it, and Alex approved the new one |
| `Get-Update.ps1` | Blocked, because it downloads code and runs it |
| `Monthly-Figures.xlsm` | Alex approved its macros |
| `LabelPrinter.exe` | Alex approved it |
| `LabelPrinter-Setup.msi` | Alex approved it |
| `Printer-Helper.msi` | Blocked, because it starts PowerShell with a hidden command |

![Sam's uploads after the second round](results.png)

**People could only do their own job.** Sam couldn't open the users, audit log, Sentinel or threat list pages. Morgan could read everything but had no button to approve or reject. Kim couldn't get in. After Priya blocked Sam, Sam was signed out and couldn't return.

**The audit log was complete.** All 431 entries reached Microsoft Sentinel with the same hashes. `brig audit verify` accepted the exported log, and refused a copy with one ticket number changed.

More pictures: [no access yet](no-access.png), [giving access](give-access.png), [uploading a program](upload-program.png), [reviewing a program](review-program.png), [reviewing an installer](review-installer.png), [a signed installer](signed-installer.png), [rejecting with a reason](reject-with-reason.png), [what the author sees](author-sees-reason.png), [a blocked installer](blocked-installer.png), [the audit log](audit-log.png), [Sentinel](sentinel.png), [someone who has left](leaver-blocked.png).

## On Windows

### Scripts

| | `AllSigned` by Group Policy | `AllSigned` and App Control |
| --- | --- | --- |
| Signed | Runs | Runs |
| Unsigned, or altered by one character | Refused | Refused |
| Unsigned, with `-ExecutionPolicy Bypass` | Refused | Refused |
| Unsigned text piped into PowerShell | **Runs, full freedom** | Runs, but restricted |

![Kim runs the signed script, and Windows refuses the unsigned one](scripts-user.png)

When Kim ran the signed `Restart-PrintService.ps1`, Windows still refused to restart the service, because Kim isn't an administrator. When Priya ran it, [the service restarted](scripts-administrator.png). A signature lets a script run. It doesn't give anyone more rights.

### Programs

| | Without App Control | With App Control |
| --- | --- | --- |
| Signed | Runs | Runs |
| Unsigned | **Runs** | Blocked |
| Signed, then altered by one bit | **Runs** | Blocked |

**Windows doesn't check a program's signature by itself.** Without App Control, signing a program changes nothing about what can run.

![App Control stops the unsigned program](app-control-stops-unsigned.png)

### Installers

With App Control on, and run by an administrator:

| | Result |
| --- | --- |
| Signed | Installed. Its set-up step ran, and the program inside was trusted too |
| Unsigned | [Refused](installer-refused.png), error 1625 |
| Signed, then altered by one byte | Refused, error 1625 |

![Windows names the publisher and the installer](installer-prompt.png)

### The workbook

The signed workbook's macro ran in Excel 2024, and its form showed the right total. The unsigned one opened, but its macro didn't run. Both used Office's strictest settings for trusted publishers.

![The form in the signed workbook](excel-form.png)

## What we fixed

- **Windows called the installer `2976fd.msi`.** It shows a made-up name unless the signature carries one. Brigalow now puts the file's name in an installer's signature, as in the picture above.
- **Small installers said they install "0.0 MB".** They now show KB.

## What to know before you share signed files

- **Clear the download mark first.** Windows marks anything downloaded, and the mark goes with the file to a shared folder. Until you clear it, [Windows asks everyone](program-asks-first.png) before a program runs, and Office opens files in Protected View. Right-click the file, choose **Properties**, tick [**Unblock**](clear-download-mark.png) and choose **OK**.
- **A form that shows when a workbook opens can [give an error](excel-protected-view-error.png)** as Excel leaves Protected View. Excel did the same with the unsigned original, so signing isn't the cause. Clearing the mark avoids it.
- **Tell Windows that your file server is on your own network.** Otherwise it warns about every program there and doesn't show who signed it. We used the Group Policy setting **Intranet Sites: Include all network paths (UNCs)**. Windows Server's Enhanced Security mode ignored it on the workstations until we turned that off.

## What this doesn't show

- **Windows 11 and PowerShell 7.** We [tested those separately](../windows-11/README.md) the same day. Here, the workstations ran Windows Server 2025, with Internet Explorer Enhanced Security turned off because Windows 11 doesn't have it.
- **Microsoft 365 Apps.** We [tested those separately](../microsoft-365-apps/README.md). Older and 32-bit Office aren't tested.
- **App Control sent by Group Policy or Intune.** We loaded the policy on each computer. It was Microsoft's `AllowMicrosoft` example plus our certificate, made [this way](../app-control/README.md#how-the-policy-was-built). A real one needs its own design and time in audit mode.
- **Software from other makers.** We wrote the program and both installers for the test.
- **Heavy use.** One person made ten uploads.

In the pictures, the site's address is covered. Nothing else was changed, apart from cropping and making the files smaller.

# Test Evidence 2 - How we tested on Windows

On 24 December 2026 (Australian time), we built a small Windows network in Azure, with accounts for five made-up people. **We ran those accounts ourselves, mostly with scripts. No real staff took part, so this shows that Brigalow and Windows work, and not how people get on with them.** The accounts used the live test site in Azure Australia East, which signs with a key in Azure Key Vault’s HSM. The network and the accounts have since been deleted.

| Computer | Used for | Person |
|----|----|----|
| DC01 | Domain controller. Sends settings to the others by Group Policy | None |
| FS01 | File server, with App Control on | Priya, administrator |
| WS01 | Making files, with Office 2024 | Sam, submitter |
| WS02 | Reviewing | Alex, approver |
| WS03 | Using the files, with Office 2024 and App Control on | Kim, who has no access to Brigalow |

Morgan, the auditor, used a private window on FS01.

| Software   | Version                                                 |
|------------|---------------------------------------------------------|
| Windows    | Windows Server 2025 Datacenter, 10.0.26100, on all five |
| PowerShell | Windows PowerShell 5.1.26100.34029                      |
| Office     | Office LTSC 2024, 16.0.17932.21222, 64-bit              |
| Browser    | Microsoft Edge 159.0.4402.78                            |

Group Policy told every computer except DC01 to trust the signing certificate and run only signed scripts, and told Office to run only signed macros. We loaded the App Control policy on FS01 and WS03 ourselves. It was Microsoft’s `AllowMicrosoft` example with our certificate added.

In the pictures, the site’s address is covered. Nothing else was changed, apart from cropping and making the files smaller.

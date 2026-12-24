# Test Evidence 7 - Windows 11 and PowerShell 7

The same day, we used the signed files on a Windows 11 Enterprise 25H2 computer, as an ordinary user. Programs and installers gave the same results as in section 5. Scripts did too in Windows PowerShell.

**PowerShell 7 ignored the setting.** `AllSigned` for Windows PowerShell doesn’t cover it, so unsigned and altered scripts ran. PowerShell 7 has a setting of its own.

![PowerShell 7.6 runs an unsigned script, although Windows PowerShell is set to AllSigned](images/windows-11-powershell-7-ignores-the-usual-policy.png)

*Figure 1. PowerShell 7.6 runs an unsigned script, although Windows PowerShell is set to AllSigned*

| Once PowerShell 7 had its own setting | PowerShell 7.6.11 | PowerShell 7.7.1 |
|----|----|----|
| Signed script | Ran | **Refused** |
| Unsigned or altered script, with or without `-ExecutionPolicy Bypass` | Refused | Refused |
| Unsigned text piped in | Ran, with full freedom | Ran, with full freedom |
| Unsigned text piped in, with App Control on | Ran, but restricted | Ran, but restricted |

![PowerShell 7.6 with its own setting](images/windows-11-powershell-76.png)

*Figure 2. PowerShell 7.6 with its own setting*

PowerShell 7.7.1 refused signed scripts for ordinary users, but not for administrators. This looks like a fault in that version, so use 7.6.

**Windows 11 stops downloaded programs, even signed ones.** SmartScreen doesn’t know a private certificate. Once we cleared the download mark, the same file ran.

![Windows 11 stops a signed program that still has its download mark](images/windows-11-downloaded-program.png)

*Figure 3. Windows 11 stops a signed program that still has its download mark*

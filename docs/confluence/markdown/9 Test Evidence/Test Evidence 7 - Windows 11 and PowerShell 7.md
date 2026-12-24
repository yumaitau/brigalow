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

**Windows 11 can stop downloaded programs, even signed ones.** SmartScreen doesn’t know a private certificate. Once we cleared the download mark, the same file ran.

![Windows 11 stops a signed program that still has its download mark](images/windows-11-downloaded-program.png)

*Figure 3. Windows 11 stops a signed program that still has its download mark*

## 7.1 Settings sent by Group Policy

We put the script settings from the *Administrator Guide* into Group Policy, and joined a new Windows 11 computer to the domain. We didn’t change its script settings by hand. The script was signed by the test site.

| What Group Policy sent | What Windows 11 did |
|----|----|
| The certificate, and `AllSigned` | Ran the signed script without asking. Refused an altered one and an unsigned one |
| `AllSigned`, without the certificate under *Trusted Publishers* | Asked whether to run software from an untrusted publisher |
| The certificate, under *Untrusted Certificates*, as in SOP 9 | Refused the signed script, and called it `NotTrusted` |

![Windows 11 refuses the altered script and the unsigned one](images/group-policy-check-broken.png)

*Figure 4. Windows 11 refuses the altered script and the unsigned one*

![After the emergency step, Windows 11 refuses a script it ran before](images/group-policy-certificate-not-trusted.png)

*Figure 5. After the emergency step, Windows 11 refuses a script it ran before*

## 7.2 Downloading, saving and changing signed files

We used the same version of Windows 11, with only signed scripts allowed to run.

**No script with different code ran.** We added code above and below the signature, moved the signature to another script, and changed and deleted parts of it. Windows refused every one, in Windows PowerShell and PowerShell 7.6.

**Saving can break a signature, even with nothing changed.** It depends on the script’s line endings.

| What we did | Windows line endings | Mac or Linux line endings |
|----|----|----|
| Saved it in Notepad or Visual Studio Code | Still valid | **Broken** |
| Saved it in PowerShell ISE | Still valid | Still valid |
| Put it in Git and took it out again on Windows | Still valid | **Broken** |
| The same, taken out with the settings a Mac or Linux uses | **Broken** | **Broken** |
| In Git, with the settings in the *User Guide* | Still valid | Still valid |

![The same signed script, untouched and after saving it in two editors](images/downloads-and-changes-saved-in-editors.png)

*Figure 6. The same signed script, untouched and after saving it in two editors*

**Downloading in Microsoft Edge works, but Edge asks first.** It asks once about a script and twice about a program or installer, even a signed one. After that, the files opened normally and kept their signatures. A program from a downloaded zip was stopped until its mark was cleared.

**We changed a signed program and installer in five ways.** Windows noticed four. The other was data added inside the program’s signature. That can’t change its code, and Windows has a setting that catches it.

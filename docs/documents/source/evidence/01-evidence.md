# The short version

**It works from start to finish.** We used Brigalow with five test accounts on five Windows computers, to upload, check, approve, sign, share and run real files. Windows ran the signed ones. With the right settings, it refused the unsigned and altered ones.

| Question | Answer | More in |
|---|---|---|
| Do signed scripts, macros, programs and installers run on Windows? | Yes | Sections 4 to 6 |
| Does Windows stop unsigned and altered ones? | Yes, once `AllSigned`, App Control and Office's own settings are on. **Not without them** | Sections 4 to 6 |
| Can people do only their own job? | Yes | Section 3 |
| Can someone change the audit log without it showing? | Not through Brigalow. Someone with full control of the database could rewrite it, and your SIEM's copy would show that | Section 9 |
| Does it work on Windows 11 and in PowerShell 7? | Yes, but PowerShell 7 needs its own setting, and 7.7.1 has a fault | Section 7 |
| Do signed files survive being downloaded and saved? | Downloaded, yes. **Saving a signed script in some editors can break it** | Section 7 |
| Does it run in Azure, in Australia, with the key in an HSM? | Yes | Section 10 |
| Do the automated tests pass? | Yes. There are more than 300, and all have to pass before a change is accepted | Section 11 |
| What happens when someone attacks it or gets it wrong? | We've done 22 rounds of this ourselves, and fixed what we found. No outside company has tested it yet. Some of it could have let a file be signed when it shouldn't have been. Each one is listed | Section 12 |
| Has an outside company tested its security? | **No** | Section 14 |

::: note
**Two settings do most of the work.** Brigalow marks good files. Windows stops the others, and only after you turn on App Control and set `AllSigned` by Group Policy. Without App Control, an altered program still ran.
:::

# How we tested on Windows

On 24 December 2026 (Australian time), we built a small Windows network in Azure, with accounts for five made-up people. **We ran those accounts ourselves, mostly with scripts. No real staff took part, so this shows that Brigalow and Windows work, and not how people get on with them.** The accounts used the live test site in Azure Australia East, which signs with a key in Azure Key Vault's HSM. The network and the accounts have since been deleted.

| Computer | Used for | Person |
|---|---|---|
| DC01 | Domain controller. Sends settings to the others by Group Policy | None |
| FS01 | File server, with App Control on | Priya, administrator |
| WS01 | Making files, with Office 2024 | Sam, submitter |
| WS02 | Reviewing | Alex, approver |
| WS03 | Using the files, with Office 2024 and App Control on | Kim, who has no access to Brigalow |

Morgan, the auditor, used a private window on FS01.

| Software | Version |
|---|---|
| Windows | Windows Server 2025 Datacenter, 10.0.26100, on all five |
| PowerShell | Windows PowerShell 5.1.26100.34029 |
| Office | Office LTSC 2024, 16.0.17932.21222, 64-bit |
| Browser | Microsoft Edge 159.0.4402.78 |

Group Policy told every computer except DC01 to trust the signing certificate and run only signed scripts, and told Office to run only signed macros. We loaded the App Control policy on FS01 and WS03 ourselves. It was Microsoft's `AllowMicrosoft` example with our certificate added.

In the pictures, the site's address is covered. Nothing else was changed, apart from cropping and making the files smaller.

# What happened in Brigalow

The pictures here show Brigalow as it looked during these tests. It has looked different since version 1.105, and does the same.

## Getting access

Each account signed in with its own password and authenticator code. At first, Brigalow let nobody in except Priya.

![Kim has signed in, but nobody has given them a role](../proof/windows-lab/no-access.png)

Priya gave Sam, Alex and Morgan a role each. It applied the next time they opened Brigalow.

![Priya gives Sam the Submitter role, and chooses which types of file Sam can upload](../proof/windows-lab/give-access.png)

## Uploading and deciding

Sam uploaded eight different files. The first six had their results in under three minutes.

| File | What it is | Result |
|---|---|---|
| `Get-LargeFiles.ps1` | A script that only reads | Signed by itself after a minute |
| `Restart-PrintService.ps1` | A script that restarts a service | Alex approved it |
| `Remove-OldLogs.ps1` | A script that deletes files | Alex rejected it. Sam fixed it, and Alex approved the new one |
| `Get-Update.ps1` | A script that downloads code and runs it | **Blocked** |
| `Monthly-Figures.xlsm` | A workbook with a macro and a form | Alex approved its macros |
| `LabelPrinter.exe` | A program | Alex approved it |
| `LabelPrinter-Setup.msi` | An installer for that program | Alex approved it |
| `Printer-Helper.msi` | An installer that starts PowerShell with a hidden command | **Blocked** |

![Sam says where a program came from. Brigalow won't accept it without that](../proof/windows-lab/upload-program.png)

![Alex reviews the program](../proof/windows-lab/review-program.png){.part}

![Alex rejects a script and says why](../proof/windows-lab/reject-with-reason.png)

![Sam sees the reason, who gave it and what to do next](../proof/windows-lab/author-sees-reason.png)

![Brigalow blocks an installer, and names the command that caused it](../proof/windows-lab/blocked-installer.png){.part}

![Sam's uploads after the second round](../proof/windows-lab/results.png)

## Staying in their own lane

| Who | Tried to | Result |
|---|---|---|
| Sam, submitter | Open the users, audit log, Sentinel and threat list pages | Refused |
| Morgan, auditor | Approve or reject a file | There's no button |
| Morgan, auditor | Open the users page | Refused |
| Kim, no role | Get in | Refused |
| Sam, after Priya blocked them | Sign in again | Refused |

# What Windows did with scripts

Kim used the files from the shared folder, like anyone in a department would.

| Kim tried to | `AllSigned` by Group Policy | `AllSigned` and App Control |
|---|---|---|
| Run the signed script | Ran | Ran |
| Run the unsigned one | Refused | Refused |
| Run a signed one with one character changed | Refused | Refused |
| Run the unsigned one with `-ExecutionPolicy Bypass` | Refused | Refused |
| Pipe the unsigned text into PowerShell | **Ran, with full freedom** | Ran, but restricted |

![Windows runs the signed script and refuses the unsigned one, even with Bypass](../proof/windows-lab/scripts-user.png)

**A signature doesn't give anyone more rights.** When Kim ran the signed script that restarts the print service, Windows wouldn't let it, because Kim isn't an administrator. When Priya ran it, the service restarted.

![Priya runs the signed script, and the print service restarts](../proof/windows-lab/scripts-administrator.png)

::: note
In an earlier test, `AllSigned` was set on the computer itself and not by Group Policy. There, `-ExecutionPolicy Bypass` did get past it. Use Group Policy.
:::

# What Windows did with programs and installers

## Programs

| | Without App Control | With App Control |
|---|---|---|
| Signed | Ran | Ran |
| Unsigned | **Ran** | Blocked |
| Signed, with one bit changed | **Ran** | Blocked |

**Windows doesn't check a program's signature by itself.** Without App Control, the unsigned program opened with no warning at all.

![App Control blocks the unsigned program](../proof/windows-lab/app-control-stops-unsigned.png)

Windows also recorded each one it blocked, as event 3077 in the *CodeIntegrity* log.

![The signed copy names its publisher](../proof/windows-lab/digital-signatures.png){.part width=7cm}

## Installers

Priya ran these as an administrator, with App Control on.

| | Result |
|---|---|
| Signed | Installed. Its set-up step ran, and the program inside was trusted too |
| Unsigned | Refused, error 1625 |
| Signed, with one byte changed | Refused, error 1625 |

![Windows refuses the unsigned installer, even for an administrator](../proof/windows-lab/installer-refused.png)

![Windows names the publisher and the signed installer](../proof/windows-lab/installer-prompt.png)

# What Office did with macros

## In a workbook people used

The signed workbook's macro ran and showed its form, with the right total. Its button worked. The unsigned one opened, but its macro didn't run.

![The form in the signed workbook](../proof/windows-lab/excel-form.png)

## In every type of file

On another computer the same day, we opened files of all eight types in Excel, Word and PowerPoint 2024. Office was set to run only macros from trusted publishers, with the newest kind of signature.

| File | Did the macro run? |
|---|---|
| Signed, all eight types | Yes, without asking |
| The same files, not signed | No |
| One file's signature on another file's code | No |
| Signed, then typed in and saved | Yes. It kept its signature |
| Signed, then its macro was changed | No. Office removed the signature |
| Signed by a publisher the computer doesn't trust | No |
| Signed, and marked as downloaded | Yes, after choosing **Enable Editing**. Excel add-ins (`.xlam`) didn't |

![Excel refuses a macro that was swapped after signing](../proof/office-macros/excel-swapped.png)

**We also tried to hide code.** Office keeps a compiled copy of each macro. We put different code in that copy after signing. Office ignored it whenever it relied on the signature. It ran only when Office was set to allow every macro, so never use that setting.

## In Microsoft 365 Apps

Later that day, we tried Microsoft 365 Apps, 16.0.20625.20254, on Windows 11 Enterprise 25H2. **We had no licence, so a sign-in window covered each program soon after it opened.** We counted only what happened before that.

| What we opened | Result |
|---|---|
| Excel workbook, template and add-in, signed | The macros ran |
| Unsigned copies of those, a workbook with swapped code, and one from a publisher the computer doesn't trust | The macros didn't run. They did once we allowed all macros, so the settings made the difference |
| The workbook signed by the test site | Its macro and form worked, once the computer trusted the site's certificate |
| Unsigned add-ins, installed in Excel and PowerPoint | **They ran,** until we set the policy that says add-ins must be signed |
| Signed add-ins, installed in Excel and PowerPoint | They ran with that policy on |
| Word documents | One signed document worked the first time. After that the sign-in window came first, so we can't say |

![Excel in Microsoft 365 Apps runs the macro in a workbook signed by the test site](../proof/microsoft-365-apps/excel-signed-by-the-site.png)

Hidden code didn't run here even with all macros allowed. So that attack doesn't work in this version, and we can't tell whether the signature would have stopped it.

# Windows 11 and PowerShell 7

The same day, we used the signed files on a Windows 11 Enterprise 25H2 computer, as an ordinary user. Programs and installers gave the same results as in section 5. Scripts did too in Windows PowerShell.

**PowerShell 7 ignored the setting.** `AllSigned` for Windows PowerShell doesn't cover it, so unsigned and altered scripts ran. PowerShell 7 has a setting of its own.

![PowerShell 7.6 runs an unsigned script, although Windows PowerShell is set to AllSigned](../proof/windows-11/powershell-7-ignores-the-usual-policy.png)

| Once PowerShell 7 had its own setting | PowerShell 7.6.11 | PowerShell 7.7.1 |
|---|---|---|
| Signed script | Ran | **Refused** |
| Unsigned or altered script, with or without `-ExecutionPolicy Bypass` | Refused | Refused |
| Unsigned text piped in | Ran, with full freedom | Ran, with full freedom |
| Unsigned text piped in, with App Control on | Ran, but restricted | Ran, but restricted |

![PowerShell 7.6 with its own setting](../proof/windows-11/powershell-76.png)

PowerShell 7.7.1 refused signed scripts for ordinary users, but not for administrators. This looks like a fault in that version, so use 7.6.

**Windows 11 can stop downloaded programs, even signed ones.** SmartScreen doesn't know a private certificate. Once we cleared the download mark, the same file ran.

![Windows 11 stops a signed program that still has its download mark](../proof/windows-11/downloaded-program.png){.part}

## Settings sent by Group Policy

We put the script settings from the *Administrator Guide* into Group Policy, and joined a new Windows 11 computer to the domain. We didn't change its script settings by hand. The script was signed by the test site.

| What Group Policy sent | What Windows 11 did |
|---|---|
| The certificate, and `AllSigned` | Ran the signed script without asking. Refused an altered one and an unsigned one |
| `AllSigned`, without the certificate under *Trusted Publishers* | Asked whether to run software from an untrusted publisher |
| The certificate, under *Untrusted Certificates*, as in SOP 9 | Refused the signed script, and called it `NotTrusted` |

![Windows 11 refuses the altered script and the unsigned one](../proof/group-policy/check-broken.png)

![After the emergency step, Windows 11 refuses a script it ran before](../proof/group-policy/certificate-not-trusted.png)

## Downloading, saving and changing signed files

We used the same version of Windows 11, with only signed scripts allowed to run.

**No script with different code ran.** We added code above and below the signature, moved the signature to another script, and changed and deleted parts of it. Windows refused every one, in Windows PowerShell and PowerShell 7.6.

**Saving can break a signature, even with nothing changed.** It depends on the script's line endings.

| What we did | Windows line endings | Mac or Linux line endings |
|---|---|---|
| Saved it in Notepad or Visual Studio Code | Still valid | **Broken** |
| Saved it in PowerShell ISE | Still valid | Still valid |
| Put it in Git and took it out again on Windows | Still valid | **Broken** |
| The same, taken out with the settings a Mac or Linux uses | **Broken** | **Broken** |
| In Git, with the settings in the *User Guide* | Still valid | Still valid |

![The same signed script, untouched and after saving it in two editors](../proof/downloads-and-changes/saved-in-editors.png)

**Downloading in Microsoft Edge works, but Edge asks first.** It asks once about a script and twice about a program or installer, even a signed one. After that, the files opened normally and kept their signatures. A program from a downloaded zip was stopped until its mark was cleared.

**We changed a signed program and installer in five ways.** Windows noticed four. The other was data added inside the program's signature. That can't change its code, and Windows has a setting that catches it.

# Sending a whole folder

On 25 December 2026 we sent a folder of ten sample files to our Azure test site, from Chrome on a Mac.

![The folder at the end: five signed, one waiting for a reviewer and three left out](../proof/folders/finished.png)

| What we tested | What happened |
|---|---|
| Four harmless scripts, two of them identical | All signed. The identical ones were checked once |
| A script that restarts a service | Waited for a reviewer. The person who sent it couldn't approve it |
| A script that downloads code and runs it | Blocked |
| A signed script, a `.bat` file and an `.xls` file | Left out, each with a reason |
| Downloading the signed copies | Four files, in their own folders. `osslsigncode` accepted every signature and timestamp |
| Fixing the blocked script and sending the folder again | Only that script was sent. It was signed |
| Putting a signed copy over its original, then sending again | It stayed signed |
| Changing a script while it waited for a reviewer | The version being reviewed was kept |

We then opened the `.zip` on Windows 11, with only signed scripts allowed. All five signed scripts were `Valid` and ran, whether or not we ticked **Unblock** first.

![Every signature is valid, and a signed script runs](../proof/folders/zip-check-and-run.png)

## A bigger folder

| What we tested | What happened |
|---|---|
| 120 small scripts at once | 115 were signed in 32 minutes. Azure or the timestamp service let the other five down |
| 120 more, after we'd fixed that | **All 120 were signed,** in 28 minutes |
| Restarting Brigalow while it checked 12 files | All 12 were signed. It started eight interrupted checks again by itself |
| Sending a folder from PowerShell on Windows 11, with no browser | It saved the signed copies in the same places. Windows said they were all `Valid` |

![The script on Windows. We've covered our address and IDs](../proof/folders/send-console.png)

# What the audit log showed

| What we did | What happened |
|---|---|
| Counted the entries in Microsoft Sentinel | All 431 were there, each with the same fingerprint as in Brigalow |
| Checked the downloaded log with `brig audit verify` | It passed |
| Followed SOP 13 on our test site on 28 December 2026: downloaded the log, checked it, and looked up the last entry in Microsoft Sentinel | All 2,961 entries passed, and the last one had the same hash in both |
| Changed one ticket number in a copy and checked again | It failed, and named the entry |

![Morgan reads who did what, and when](../proof/windows-lab/audit-log.png){.part}

![The Sentinel page](../proof/windows-lab/sentinel.png)

# What we tested in Azure

These were done from 23 December 2026 to 1 January 2027, in Azure Australia East.

| What we did | What happened |
|---|---|
| Installed it by the *Azure Deployment Guide*, used it as a client would, broke it and deleted it, on 29 December 2026 | A working site in 28 minutes. An upgrade, a move to a restored database, going back to an earlier version, a lost signing key and a site that isn't on the internet all worked. `docs/proof/trial-installation` has each test, what we fixed, and what it didn't cover |
| Installed 1.114 by the guide again, restored its database, and upgraded a 1.105 site with its data, on 1 January 2027 | 28 minutes to install, 9 to restore and check, and 4 to upgrade. The site answered all 105 checks during the upgrade. Signed files, the audit log and a waiting script were unchanged. `docs/proof/clean-install` says what it didn't cover |
| Signed scripts and an ordinary file with an HSM key | OpenSSL, `osslsigncode` and Windows accepted them |
| Sent a fingerprint straight to the script key, skipping the checks | Refused |
| Installed Brigalow from nothing, with only our scripts | Ready in about 17 minutes. No password was typed, shown or saved |
| Tried to read the password vault from the internet, as the Azure Owner | Refused, and recorded |
| Restored the database to a new server | Ready in 8 minutes, with every audit entry |
| Had a script in the sandbox try to reach other systems | The first try could look up a name through Azure's own DNS. We blocked that, and nothing got through after |
| Replaced the signing key, with scripts uploaded the whole time | None was refused, and the new key took over within minutes. Two of 27 were being checked when Brigalow restarted, and were never signed. We've fixed that since |
| Signed a script with Azure Artifact Signing | It worked. Its certificate changes about once a day, so it doesn't suit computers that rely on `AllSigned` |
| Sent email from a shared mailbox in another tenant | It arrived, with no password stored anywhere |
| Sent two scripts from a real GitHub Actions pipeline, running on Linux | Both were signed about 75 seconds later. The one with Linux line endings got a warning. The one with the settings in the *User Guide* didn't |
| Let a real GitHub Actions pipeline sign in with no password, using an identity that lasts five minutes | Its script was signed. The same pipeline on another branch was refused, and so was another workflow on the same branch |
| Checked what the audit log says about pipelines that were refused | It named both pipelines, what Brigalow didn't trust and GitHub's run numbers. An API token used after it was turned off was recorded too. All of them reached Microsoft Sentinel |
| Had a real pipeline send five fingerprints and a script from a branch Brigalow doesn't trust | It refused all six. The audit log has one entry for them, not six |
| Ran four pipelines on a real GitLab server, made for the test, with no password | The one on the trusted branch had its script signed in 63 seconds. Another branch, a merge request and a tag were refused |
| Had a real Azure DevOps pipeline sign every script in a repository, with no password | Two of six were signed straight away, and a reviewer approved four. The next build sent nothing again, and published all six. After one script changed, only that one was sent. When a file was approved later, the next scheduled build collected it by itself. Another branch was refused. `docs/proof/azure-devops` has the details |
| Ran the ready-made GitHub workflow on GitHub's own Linux and Windows computers, with a stand-in for Brigalow | It failed while a script was waiting, with a warning on the right line. After an approval, a re-run published every signed copy. `docs/proof/github-workflow` has pictures |
| Ran the signing report on a file share with 15 files, on Windows 11 | Every result was right. 20,000 files took under 4 minutes on the computer's own disk, and 10 over the network |
| Let Brigalow check its signed files again by itself, for the first time | Of 304 files, one now needs a reviewer: the same script we'd found by checking them ourselves. None was harmful |
| Looked at when each signed file was last checked, on 27 December 2026 | All 315 had been checked again within the last 21 hours. Nothing new was found |
| Stopped one of two identical signed scripts | Both were blocked, and the same script was refused when we uploaded it again. The block list had the hash that `osslsigncode` works out from the signed copy |
| Sent three scripts from the command that Visual Studio Code uses, signed in with the Azure CLI | One signed, one waiting for a reviewer and one blocked, each with its line numbers. In Visual Studio Code on Windows, the same answers were underlined in the script. `docs/proof/vs-code` has pictures |
| Checked signed files from the site with `brig verify`, without Windows | It accepted all 15: 12 scripts, an installer, a program and a workbook. It refused every script, program and installer once we'd changed its contents or added to its end |
| Tried six scripts in a second sandbox, on Windows | Two that only read Windows details no longer needed a person. The other four still did, including one that faked having run a command. The reviewer of a script that hid `Stop-Service` in pieces would see the real command. `docs/proof/windows-sandbox` has the details |
| Turned that sandbox on for the test site, and uploaded two scripts through the website | One that lists stopped services was signed after five and a half minutes, with no person. One that restarts a service went to a reviewer, who could see the service's name even though the script had split it in two |

![Four pipelines on a real GitLab server. Two of them pass because they check that Brigalow refuses them](../proof/gitlab/pipelines.png)

![What a reviewer sees after an Azure DevOps build. The grey box covers our organisation's name](../proof/azure-devops/waiting.png)

# What the automated tests cover

There are more than 300. GitHub's computers run them before a change is accepted, and all have to pass. They run against a real database, a software HSM and a test sign-in service. The list is in `docs/acceptance-tests.md` in the repository.

| Area | Examples |
|---|---|
| Checking scripts | About 1,000 short scripts and formatting files with known answers, including ones that hide what they do |
| Deciding | Nobody approves their own file. A block can't be overridden. A rejection needs a reason |
| Signing | Signed scripts, programs and installers pass an independent checker, `osslsigncode`. Altered ones fail |
| Macros | Brigalow works out the same hash as Microsoft's own tool for four files made in Office 2024 |
| Keys and policies | Only a custodian can change a key. Only an administrator or a project administrator can create a policy. A form with a mistake saves nothing |
| Checking signatures | `brig verify` refuses a file with code added after its signature, or hidden beside it |
| Build pipelines | Another project, branch, merge request or organisation is refused, for GitHub, GitLab and Azure DevOps |
| Reviewing | What changed since the last signed version is shown, down to one letter that looks the same. An earlier rejection is shown first |
| Restarts | Checks that were interrupted start again from the beginning. A file cut off three times fails |
| Folders | Each file has its own decision. A file being reviewed can't be swapped. A folder that stopped part way never looks finished |
| Separation | One organisation can't see or change another's records |
| Deleting old files | Nothing goes before its period ends, and the website's own login can't change a file or erase one early |
| Audit log | Changed, removed and reordered entries are found |
| Accessibility | Every page passes the WCAG 2.2 A and AA rules that a tool can check, on a wide screen, on a narrow one and in dark colours. `docs/assurance/accessibility.md` goes through each criterion |
| Damaged files | Every build feeds deliberately damaged files to the code that reads them |

# Using it badly on purpose

On 29 December 2026 we ran a copy of Brigalow on our own computer, with made-up people and files. First we used it as a developer, a reviewer, a security officer and an administrator would. Then we tried to break it.

| What we tried | What happened |
|---|---|
| Approving your own file, from the page, with a forged request, through the API and with your own API token | Refused every time |
| Opening, reading or downloading another developer's file | Not found |
| Sending an approval from another website, or with the wrong page code | Refused |
| Using an API token to approve, to read other people's files, or to have a bare fingerprint signed with the scripts key | Refused |
| Blocking a reviewer who still had a file open | They were signed out, their approval was refused and they couldn't get back in |
| Changing or deleting audit entries, decisions or uploaded files with the website's own database password | The database refused |
| Marking a request as approved with that password | **It was signed, with nobody's approval.** Fixed: Brigalow now checks the recorded decisions, the policy, the key and an uploaded file again just before it signs. **Someone with that password could still add a made-up decision,** so treat the database like the signing server |
| Giving a variable or a command a name with a letter that only looks like an ordinary one | **It was signed unread.** Fixed: a person has to read it, and the page points the character out |
| A script with 100,000 lines, an empty file, a damaged one, one already signed, and unusual text encodings | Signed, sent to a reviewer or turned away, with a message that said why |

Later the same day we did it again, with other people and other tricks.

| What we tried | What happened |
|---|---|
| A build with 41 untidy files: accents, spaces, empty, already signed, dangerous, and one named like a command for the build system | 35 were signed, and each was exactly its original with a signature added. The build failed and said why for each of the others. The odd name gave no command |
| Cancelling a build while it was sending, then starting it again | Nothing was sent twice, and everything was collected |
| A pipeline's identity that ended every two minutes | The build got new ones by itself |
| A build whose API token had expired | **It said only that something went wrong.** Fixed: it says the token wasn't accepted, and what to do |
| Approving a file while the build was running | **The build said its signed copy couldn't be downloaded.** Fixed: the build looks again before it finishes, and collects it |
| Using a stolen pipeline identity to approve, change settings, read other people's files, use another branch or project, or sign a bare fingerprint | Refused every time |
| Using it to swap a file while the real build was collecting | Refused while the first was being checked. After that, the build noticed the contents were different, saved none of them and failed |
| Using it to send files as fast as possible | It was told to wait after about 50, so everyone else could still get theirs checked |
| 41 ways to hide a command: long lines, odd encodings, nested scripts, an archive in front, code in places people don't look | 39 were sent to a person. The other two were only comments, and ran nothing |
| Seven decisions on one file at the same moment, from two reviewers | One counted |
| A reviewer whose role was taken away, with the page still open, an old link from an email and an old session | Refused every time |
| Reviewing with only a keyboard, on a small laptop screen | Everything could be reached and seen |
| Being signed out while typing the reason for a rejection | **The reason was lost.** Fixed: it's still there after signing in again |
| Two files whose names differ only in capital letters | **Both were signed, and Windows would have kept one.** Fixed: the second is left out, with the reason |
| Mistyping the organisation's name while installing | **It couldn't be corrected.** Fixed: one command corrects it |
| A group that wasn't created, one group used for two roles, or a wrong number in a network range, while installing | **Nothing noticed the first two, and a slip could have let in a large part of the internet.** Fixed: the tool stops before it changes anything |

On 30 December we did it a third time, with jobs that come up months after an installation.

| What we tried | What happened |
|---|---|
| Upgrading from 1.81 to 1.82 and to 1.83 while files were waiting and one was being checked, then going back to each | Nothing was lost. Pages left open before the upgrade still worked after it, and so did a half-typed reason. **The guide said to get a version by its tag, and there were none.** Fixed: each version has a tag, a list says what changed, and Brigalow shows which one it is |
| Letting the signing certificate run out | Administrators and custodians were warned beforehand. Afterwards, developers were told before they uploaded, reviewers could only reject, and nothing was signed with it. A script signed earlier still passed an independent check, because of its timestamp |
| An auditor with only a file from a server, six months on, after Brigalow had deleted its copy | Its fingerprint found the record, with who approved it and when. **The page showed only the original's fingerprint, which is different.** Fixed: it says so, and there's a guide for this job |
| Losing the database, and restoring a copy from before files were signed, rejected and stopped | Brigalow carried on. The procedure lists what to do again. **The log used some numbers a second time, and nothing said why.** Fixed: an entry marks the move |
| An approver taken out of the Entra ID group, still signed in | **They could have gone on approving for up to an hour.** Fixed: they're asked for again first, and nothing is saved if the answer is no |
| The same, with the sign-in service down, or not answering Brigalow | Nothing was saved, and the page said so |
| Dodging that check: an extra field, an address written differently, a different sign-in header | All refused, and nothing was saved. **An earlier draft let all three through,** which our reviewer found before release. Each action now checks for itself |
| Approving in two tabs at once while access was being checked | One was signed. The other said it probably wasn't saved, and it wasn't. Tabs that were already open went on working |
| An approver blocked before the second approval | The file wasn't signed |
| An administrator with a second account, who gave each one a role and approved their own script | **It was signed.** Nothing here can tell that two accounts are one person. The log shows each step, and nobody can change it through Brigalow. Now every administrator gets an email too |
| The same administrator trying to weaken the rules: a policy with the same name, one that needs nobody, their own roles, signing with the scripts key directly | Refused. With the server's settings changed too, risky scripts still weren't signed |
| Two approvals and a rejection at the same moment, six times | Each ended one way: signed with two approvals, or rejected |
| Swapping one file's stored signature for another's, with the website's database password | Brigalow wouldn't hand out the file. The database refused changes to files, decisions and the log |
| Sending many programs at once, to hold up an urgent script | **It would have waited behind all of them.** Fixed: it waits for one or two |
| Changing the downloaded audit log in 14 ways | 11 were refused, and one made no difference. **The two that cut off the end looked fine.** Fixed: the tool says when the log was made, and warns if the end is missing. Compare it with your SIEM to be certain |

Later that day we did it a fourth time. We looked hardest at files that need two approvals, and at whether a reviewer can be shown something other than what Windows runs.

| What we tried | What happened |
|---|---|
| Two approvals needed, and the first approver lost the role before the second approved | **It would have been signed with one real approver.** Fixed: the first approval stops counting, the second is kept, and the file waits for another |
| The same, when the first approver hadn't signed in for 13 hours, or had been blocked | The same. The first approver could sign in and approve again, unless they were blocked |
| Taking the role away after the last approval, just before the file was signed | It wasn't signed |
| Taking somebody out of the Entra ID group a few hours after they approved, when they hadn't signed in since | **Their approval still counts, for up to 12 hours after they last signed in.** Brigalow can't see groups by itself. Blocking them in Brigalow ends it at once |
| Signing in from the command line with a token made before somebody left the group | **It would have brought the role back, and restarted the 12 hours.** Our reviewer found this before release. An old token now counts from when it was made, and never replaces a newer answer |
| Installing with the wrong ID for the administrators' group | **The first administrator was told to ask an administrator, and there wasn't one.** Fixed: the page says what to check, and the guide has a command that compares every group |
| Installing with a policy name typed wrongly | **Nothing said which name.** Fixed: the **Policies** page and the log name it |
| Installing with the wrong address for the timestamp service or the sandbox | The file's page and the administrator's overview said which service. The log now names the server it tried for timestamps |
| An author noticing a mistake after the first approval | **Their page said they didn't need to do anything.** Fixed: it says to ask a reviewer to reject it, then upload the corrected one. An author can't take a request back |
| Sending the corrected script while the wrong one still waited | The wrong one's page said that a newer one existed. **The reviewer's list didn't.** Fixed |
| Blocking an approver who's left, then dealing with the file they'd approved | It waited for a third person, and was signed after that |
| Asking whether a file found on a server was signed here, by its fingerprint: the signed copy, a copy with one space added, and a script that was never sent | Only the signed copy was found. For the changed one, the page gave the possible reasons |
| 18 scripts written to fool a reviewer's eyes: other encodings, letters that Windows PowerShell 5.1 reads as quotes, odd line endings, characters that move the cursor, code 3,000 characters to the right or 4,000 lines down | 11 weren't accepted, because of their encoding or an old signature. One was blocked because PowerShell can't read it. The other six went to a reviewer, with the hidden command named and its line number |
| A stolen API key, used from somewhere else: 54 requests for other people's files, approvals, settings, more keys and web pages | It could send files, as it's meant to, and read its own key's public certificate. Everything else was refused. A risky script it sent waited for a person, who saw whose key it was |
| A developer and a key custodian opening 94 addresses that administrators, approvers and the author could reach | None showed them somebody else's file |

The fifth time, we looked at urgent nights, busy pipelines and new administrators, and at attacks on the check itself.

| What we tried | What happened |
|---|---|
| A reviewer who'd approved a file sees a problem, either straight away or when they're asked to approve it again | **They couldn't reject it.** Fixed: they can, until the last approval comes. It's rejected at once, both decisions are kept, and the author, the other approver and the audit log all see why. Putting it back in the queue in the database didn't get it signed |
| On call at night, with two approvals needed and one approver awake | **The page said "Another reviewer", and not who.** Fixed: it names them, whoever signed in last first. Approving your own was refused. An administrator could give a colleague the role, and the log showed it given, used and taken back |
| Thirty scripts from three Azure DevOps pipelines at once, with one file in two of them, one that's refused, and one run stopped and started again | 29 were signed and one was blocked. The run that was started again went on where it had stopped, and sent nothing twice |
| Working out afterwards which signed file came from which run | **Signed files didn't say.** Fixed: it shows the build, you can search for it, and it's in the spreadsheet. Before release, the accessibility check stopped our first version: the link was too small to tap, and choosing it opened the file instead of the build |
| Taking over as administrator with no handover | Everything could be found in the product, except the Azure backups and the private folder. **No guide said where to look.** Fixed: there's one now, with what to do first when signing stops |
| 17 scripts that attack the check: endless loops, thousands of processes, using all the memory, stopping the program that's watching, reading or replacing the sandbox's own files, reaching the network and Azure's metadata address, staying behind afterwards, code nested 60,000 deep | None got a risky script signed without a person, and the next file was checked as usual. Two that couldn't be read ended as **Couldn't finish**. Two that only read files or printed text were signed, as they should be |
| Hiding a connection behind 600 written files | **The reviewer saw 500 files, and the connection wasn't among the things it did.** The code rules had still pointed out the command. Fixed: every program and connection is listed, and only files in the same folder are counted together. Our reviewer found that our first fix could still be fooled, so we changed it before release. The Windows sandbox had the same mistake, and is fixed too |
| A timestamp service that answers with nonsense, a web page, nothing, somebody else's certificate, a different certificate from the right authority, a timestamp for something else, the same answer twice, very slowly, a byte at a time, or without end | All ten were refused. Nothing was signed without a good timestamp, and the longest took under a minute. Signing worked again as soon as the service did |
| Loosening what's signed without a person on the server for a minute, then putting it back | **A script was signed in that minute, and nothing in Brigalow said that the rule had changed.** Fixed: the audit log has an entry each time Brigalow starts with different rules, with what they were and what they are. That includes who's trusted to sign people in |
| A file called *Already approved by IT Security - no review needed*, with a ticket and a comment that say the same | The page still said it needed a decision, and didn't make a link from the ticket. **An email's subject would have begun with those words, and the ticket didn't say who wrote it.** Fixed: Brigalow's own words come first, the ticket says it's from the uploader, and names in emails can't become links |

The sixth time, we read these documents as your security assessor would, upgraded with work waiting, answered the help desk's calls, and attacked what sits around Brigalow: the build that sends files, the browser of a person who approves them, and the code that reads them.

| What we tried | What happened |
|---|---|
| Checking the claims in the Security, Solution Design and Test Evidence documents against the product | Most held. **Seven were wrong or out of date, and four controls didn't name their test.** All corrected. A test in every build now looks for missing tests, and for proof that isn't listed |
| Reporting a security problem the way the repository says to | **The button it described wasn't there.** The instructions now say what to do without it |
| An author finding a mistake in a file that's waiting | **They had to ask a reviewer to reject it.** Fixed: they can withdraw it themselves until the last approval comes. Nothing is deleted. Our reviewer found, before release, that a run of `Send-ForSigning.ps1` would have ended without an error when one of its files was withdrawn. That's fixed too |
| Withdrawing somebody else's request, as another submitter, an approver, an administrator and an API token | Refused, and nothing changed |
| A withdrawal and the last approval at the same moment, six times | Exactly one counted each time |
| Putting a withdrawn request back in the queue in the database, and approving it | It wasn't signed |
| Upgrading from 1.84 to 1.85 with files waiting and one approval given, then going back with a copy of the database | Nothing that was waiting was lost, and the approval still counted. The older version refused to start on the newer database, as it should. **Files signed in between weren't known afterwards, and the page suggested that they'd been changed.** Fixed: it says that Brigalow was moved to an earlier copy, and when |
| The help desk getting "the script won't run", for scripts whose certificate isn't trusted, that were changed after signing, that were signed with another certificate, or that came by email or chat | **Three led nowhere in our guides.** Fixed: the *Administrator Guide* has a table that goes from what Windows says to the cause |
| Asking the API for things the pages don't offer: other people's files and reasons, exports, keys, tokens and other people's requests | All refused. A file that isn't theirs looks the same as one that doesn't exist |
| A hostile page open in an approver's browser | It couldn't put Brigalow in a frame, send a decision, read anything, or see into a window it had opened. We've added three more browser protections that a scanner would look for |
| Something standing in for Brigalow, which gives a build a different script as the "signed copy" | **`Send-ForSigning.ps1` saved it.** Windows would have run it, if it had really been signed for some other reason. Fixed: the script compares each copy with what it sent, doesn't save a different one, and stops |
| Files of every accepted kind, damaged in ways one wrong byte never reaches: numbers at their limits, and blocks moved, repeated or cut out. 20,000 copies of each | None crashed Brigalow. **Some damaged installers were accepted, then failed after the checks,** and their author was told that Brigalow had a problem. Fixed: they're refused when they're uploaded |
| Installers built to be slow to read: thousands of actions looking for parts that aren't there, thousands of scripts, and a list of parts that has to be walked from one end | **A 2 MB one took 2.5 seconds, which is 16 times as long as one a quarter of its size.** Fixed: each part is looked for once, and there's a limit on what one can hold. The slowest now takes under a tenth of a second |
| A program filled with the start of a web address | **A 7 MB one kept a processor busy for two minutes, and its own page didn't open.** Other people's files were still checked. At 50 MB it would have been about an hour each time it was read, so a few of them would have slowed Brigalow for everyone. Fixed: reading a 47 MB one and a 20 MB one took the server under 3 seconds of work in all. The malware scan gives up on the larger one, so it isn't signed |
| The same idea against scripts, macros, formatting files and Office files: 71 repeated patterns, very deep nesting, and 60,000 attributes on one item | The time grew in step with the size, which is limited |

The seventh time, we did three longer jobs from start to finish: a records request about someone who'd left, a module of 198 files, and a signed script that turned out to be harmful. Then we attacked what people read, and what one account can use up.

| What we tried | What happened |
|---|---|
| Gathering everything about one former employee, as an auditor | **The audit log's spreadsheet had everybody in it, whatever we'd searched for, and the search didn't find what other people had decided about their files.** Fixed: the spreadsheet follows the search, a person's files count, and SOP 25 has the steps |
| Putting a case on hold, then letting the retention period pass | The held case was complete, with all three versions, their reasons and their originals. The rest were deleted, and the log said when and why for each. **A held file's page still told the administrator when it would be deleted.** Fixed |
| Sending a 198-file module, with the page closed by accident twice | It carried on each time, nothing was lost and nothing was sent twice. **After the first time, the page only said to keep the other page open.** Fixed: it says how to carry on |
| Files in that module that other companies had signed, an empty one, and a catalogue file | The signed and empty ones were listed with the reason. **Nothing said that a catalogue stops matching once the module's files are signed.** The *User Guide* does now |
| Working out which files on a server are the current signed ones | **We couldn't.** An old version still says it's valid, and the spreadsheet had only the originals' fingerprints. Fixed: Brigalow says when there's a newer one, and `Get-SigningReport.ps1` compares a whole folder with its list |
| Stopping a harmful script | The same file under another name was stopped as well, and sending it again was blocked. A copy that was already waiting could be approved, but nobody could download it. **Nothing pointed out that another version was still signed.** Fixed |
| Sending the stopped script again with one empty line added, and under a new name | **A reviewer saw it with no mention of the one that was stopped. If the checks had found nothing in it, no person would have seen it at all.** Fixed: a person decides, and is told what was stopped and why. Rewriting the code still gets past that. Our reviewer found, before release, that our first version told whoever sent the file about somebody else's, and asked about the same file every time a build sent it. Both are fixed |
| Getting an old version signed again after it was replaced | **It was accepted as new, and became the newest.** Fixed: it goes to a person, who's told that a newer one has been signed |
| Names, tickets and reasons built to deceive: 18 file names and 16 ticket numbers, with formulas, line breaks, links, invisible characters and text that runs backwards | 14 of the names were refused. In every spreadsheet, on every page and in the log, the rest were harmless text. Text from an author can't add a row, run as a formula or become a link. We also cover the wide forms of = and + now |
| 3,000 requests from one account, then one urgent one from a colleague | **The urgent one was last of 3,029 in the reviewers' list.** Fixed: after somebody's first 20, the rest of theirs come after everyone else's |
| One account sending as much as it could | It was held to 50 files being checked at once, and reviewers got one email a minute at most. **Nothing limited how much it could store, so a build that sent a 50 MB installer every five minutes would have filled the database in about two days.** Now it's 5 GB a day for each person or build. That still adds up, so watch the storage |
| Four servers going for the same approved request at the same moment, for each request in a race | Each was signed once |

The eighth time, we started with what the last version changed for people already using Brigalow. Then we let the signing certificate run out, ran a build in parallel jobs, came back to two weeks of requests, and tried being two people at once.

| What we tried | What happened |
|---|---|
| Stopping an ordinary script, to see how many innocent ones would then go to reviewers. We tried it with each of 951 different real scripts | 63 of them would have sent another file to a reviewer. In 60, it was a file with the same name, and in two it was the same code kept in another file. Only one was a different script, which happened to have the same three lines. **A script made of nothing but the lines most scripts start with would have matched 45 others.** Fixed: such lines don't count by themselves |
| A pipeline that goes back to an earlier release at night | With `Send-ForSigning.ps1`, it got the same signed copies again in seconds, with no reviewer. With plain uploads, it needs one, and the build says so and stops. **No guide mentioned going back.** There's a section now |
| Reaching the daily limit part way through a folder | A pipeline stopped with the reason for each file. **A folder sent by a person looked finished, with six files missing. One file sent from Visual Studio Code waited for ever.** Both fixed, and the limit is a setting now |
| Letting the signing certificate end, with requests waiting | Administrators and key custodians were told in time, on the overview and the **Keys** page. Our copy sends no email, so we didn't see that warning this time. After it ended, nothing could be approved, new uploads said why, and files signed before still downloaded. The steps in SOP 8 worked from there, with stand-ins for the certificate authority and the Azure commands. **It didn't say that you can start late.** It does now |
| Clearing those requests from a reviewer's list, by rejecting them as the page said to | **A build took that as a no to the file, so it would never have sent it again with the new key.** Fixed: they close by themselves, as something that couldn't be finished |
| Two jobs of one build sending the same files at the same moment | Both got every signed copy. **When a file needed a reviewer, approving it once wasn't enough:** the build went on waiting for the other request. Fixed |
| A reviewer coming back to 45 requests from three people | The ones closing soonest came first, and a replaced one was marked. **An urgent one was near the bottom, and the list didn't show its incident number. After each approval, they had to go back to the list by hand.** Both fixed |
| A developer having a build send their script, then approving it themselves | **It was allowed, and nothing said so.** Brigalow knows the build, not who wrote the script. The page now says that, and our guides say how to prevent it |
| An administrator blocking the other administrators, then changing how long files are kept | It was all in the audit log. **But the only person emailed was the one doing it.** Fixed: everyone who was an administrator hears, including the one who was blocked |
| Changing a file in the database after it was approved, and another after it was signed, with the database owner's password | The first wasn't signed. Nobody could download the second |
| Looking for ten passwords, tokens and session cookies in a database backup, the server's log, both audit exports, eight pages and the answers to bad requests | None were there |

The ninth time, we again started with what the last version changed. Then we lived through a client's first week, answered someone on the service desk, and lost the database machine. After that we tried to trick a reviewer with what the page shows, and to get in as another project's build.

| What we tried | What happened |
|---|---|
| Hiding a message in a script with characters nobody can see, of the kinds used in real attacks on code editors | **On the page, the text looked empty. Another script with one was signed without a person.** Brigalow marked many such characters, but not these. Fixed: every kind we know of is shown by its code, and any of them sends the script to a person. Our reviewer then hid a message in our first fix, behind wide blanks, and in what the checks quote from a script. Both are closed. Of 3,026 different real scripts, five have such a character, and 55 have ordinary emoji that don't count |
| A command that copies one file over another, with Hebrew names | **The page showed the two names the wrong way round,** as a web browser does with Hebrew. Fixed: code is always shown in the order PowerShell reads it |
| Seven altered versions of approved scripts: one space, small letters, two lines swapped, a command after a lone line-ending mark, a change 5,000 characters to the right, 60 changes with a bad one at the end, and other line endings | Each change was shown, or the page said that it couldn't show everything and to read the whole file |
| One command that sends files to another computer, among 1,400 harmless-looking ones | The page pointed it out by itself, with its line. The others were one line in the list |
| Nine scripts with accents or dashes, saved in a way that Windows PowerShell 5.1 and PowerShell 7 read differently. In some, only one of the two would have run a hidden command | None was accepted. The message said how to save them |
| 22 identities from other projects, repositories, branches, tags, pull requests and organisations, some with the trusted pipeline's name | All refused |
| Opening 81 addresses and trying 84 changes, as nobody, as someone with no role, and as another developer | Nothing of anyone else's was shown or changed. A developer can read the signing key's public certificate, which is in every signed file anyway |
| Making something unsigned look signed: another script's signature, code after a signature, a security catalogue under four names, a signed script under another name, and a comment that says it's approved | Eight of 12 were refused. The other four waited for a reviewer like any script, and nothing on the page said they were signed |
| Two builds with the same file and different tickets, then a third after one was approved | One approval was enough, and the log has both requests with their tickets. **The third run sent nothing and collected the copy, and the log didn't say which run it was.** Fixed: it has the run's number. Its ticket still isn't in Brigalow, so look for that in the run |
| Making someone an approver by mistake, who then approved a harmful script | Their page led to what they'd approved, and another approver stopped it. **The procedure for changing a role didn't say to look.** It does now |
| An installation without email | **Nothing said what nobody would hear about,** such as an administrator who's been locked out, or that changes to Entra ID groups are never in Brigalow. Fixed: the **Email** page and the *Administrator Guide* say so, and where to look instead |
| Someone at the service desk, with only "Windows says this script isn't trusted" | The *Administrator Guide* led to whether it was the file, the certificate or the computer. **It didn't say how to tell that it's an old version.** It does now |
| Losing the database's computer while one file was being checked, one was waiting and one had just been approved, then restoring to a new one | All 34 tables were the same. The approved file could be downloaded, the waiting one could be approved, and the one being checked started again by itself within two minutes |
| Letting a certificate end after its replacement was in use, with 22 requests still waiting on the old one, and a stand-in for the mail service | An administrator and a key custodian had been emailed beforehand. All 22 closed ten seconds after it ended, and each of the four people who'd sent them got one email. **Each file's page still said to tell the administrator, and that trying again wouldn't help.** It would have: one that was uploaded again was signed. Fixed: the page says there's a working key, and to upload it again |

The tenth time, we started with what the last version does to ordinary scripts. Then we replaced the signing key while builds were running, traced a harmful script two days after it was signed, and upgraded from 1.80 and went back.

| What we tried | What happened |
|---|---|
| Ordinary scripts with a byte order mark, Arabic, Hebrew, Hindi or an emoji, and text pasted from Word | Those were signed as usual. Persian text, and an emoji made by joining two, went to a reviewer. **The author was told only that there were characters nobody could see.** Fixed: the checks name the character and its line, and Help says how to take it out. A curly quote from Word gave a message about a missing quote. It now says what the cause is |
| Finding scripts with hidden text that were signed before Brigalow looked for it | The first daily check after the upgrade gave ours to a reviewer |
| A build that only collected signed copies, traced from its ticket | **Nothing in Brigalow had the ticket.** Fixed: it's in the audit log, with the run's number |
| A server clock that's ten years fast | **Every waiting request would have been closed for good.** Fixed: nothing is closed for its certificate while the server's clock and the database's disagree, and the **Overview** says so |
| Whether an administrator is told to protect a branch before they trust its pipeline | **It was the last step, after the pipeline was trusted, and for GitHub only.** Fixed: it comes first, with the settings for each build system and a way to test them |
| Replacing the signing key by the guide, with a build running and another using an API token | Files signed before still downloaded. **All 13 files of the build and two from the API token were turned down, because both were set up for the old policy, and the message didn't say so.** Fixed: it does, **Users** marks the token, and the guide has you make the new ones before the switch |
| Finding every copy of a harmful script: the same file under another name, a later version, and the same code under a third name | Stopping it stopped the exact copy, and pointed out the later version. **Nothing pointed out the third, which could still be downloaded.** Fixed: **Find files with this code** lists all of them. Our reviewer found that a short script, or one odd comment, would have got past our first version. Neither does now |
| Upgrading from 1.80 to 1.89 with files waiting, then going back by the guide | The upgrade lost nothing. **Going back failed twice: the older version wouldn't start with a setting that the newer tool always wrote, and couldn't take a step that the tool ran on the restored copy.** Fixed: the tool only writes settings an older version knows, unless you chose a newer one, and leaves out a step it doesn't have. The guide now says when a copy of the database is needed |
| Approving twice, rejecting, withdrawing and stopping one request, all at the same moment, eight times | One counted each time, and the log had only that one |
| 24 nearly identical versions of one script, with a harmful line in one of them | 23 were marked as replaced by a newer one. The harmful line was a finding of its own, with its line number |
| Reading the database as its owner | The scripts can be read there, and names and sign-in names. API tokens and sessions can't be used. **The *Security* document didn't say that the scripts can.** It does now |

The eleventh time, we checked the last version's own changes among thousands of scripts. Then we were a security team checking our *Security* document, an author whose script was rejected three times, and an administrator with no handover. We also tried to get something signed that nobody would notice.

| What we tried | What happened |
|---|---|
| A build, with the server's clock 5 and 25 seconds slow | **Azure DevOps builds were refused, with a message about the token.** Fixed: up to 30 seconds is allowed, as it already was for the time an identity was made. 90 seconds is still refused, and the audit log says to check the clock |
| Tracing a harmful script among 3,000 signed ones that share its header and functions | It took 0.2 seconds, and none of the 3,000 were listed by mistake. **Two files with its harmful line beside other code weren't listed.** Fixed: you can search for only the harmful lines, and that found both |
| Checking each number in the *Security* document against the code | The limits, browser protections and database rights were as it says. **Some of its automated tests couldn't be found by the number it gives.** Fixed, and every build checks it now |
| Rejecting a script three times with only "no" | It was accepted. **The author was told to "make that change", and nobody had named one.** Fixed: the website asks for more than one word. An earlier rejection has a link to every time the file was sent |
| Taking over as administrator with no handover, again | The guide led us to everything but one thing. **Nothing in Brigalow listed the builds that need no token.** Fixed: **Users** does, and says that it can't see whether a branch is protected |
| An administrator who makes a second account a reviewer, signs with it, and puts everything back within half a minute | They couldn't change their own access. The second account couldn't approve a file it had sent. The email about its new role still went out, and both changes were in the audit log |
| Hiding code from a reviewer: 4,000 spaces to the right, 30,000 empty lines down, after a lone carriage return, and after line breaks that only some programs know | All of it was on the page, and long lines wrap. The command was named with its line, or the odd character was. Text in an older encoding, a zero byte and code after a signature were refused when uploaded |
| A build's identity, stolen and used for another project, organisation, branch or pipeline, or to read files, approve or make a token | Refused every time |

The twelfth time, we filled a copy with a made-up year: 20,000 files from 150 people, with 160,000 entries in the audit log. We did an operator's ordinary day in it, and followed our guide as a desktop engineer with 200 computers. We reviewed files on a phone and with only a keyboard, and attacked sign-in, Brigalow's own connections and the installation.

| What we tried | What happened |
|---|---|
| Starting 1,100 sign-ins without an account | It took two seconds. **Nobody could sign in for the next five minutes.** Fixed: the oldest unfinished one is given up, never the new one. After 25,000 of them, a person still got in |
| Using a sign-in answer twice, in another browser or for somebody else, and a session after signing out | Refused every time |
| An ordinary day after a year | Every page opened in under a tenth of a second, and every search took under one. The whole audit log downloaded in 2 seconds, and checking it took one |
| Backing up that year and restoring it | 7 and 31 seconds on our computer. Every audit entry was the same |
| The daily look at everything that's been signed, after a year | About 100 files a minute, so all of them fit in a day |
| Making 200 computers trust signed scripts, by the guide alone | **It didn't say how to find the ones a policy had missed, or how to take the policy away again.** Fixed: a script lists them, and the guide has both |
| Taking that trust away again | **The guide said to remove the certificate first, which would have stopped every script at once.** Fixed: the policy goes first, then the certificate |
| Reviewing a changed script on a phone, and with only a keyboard | Both worked. The changes came before the code, nothing was off the screen, and a half-written reason was still there after closing the box |
| A long reason for a rejection | The author got all of it on the page, in the email and in a build's messages. More than one word is needed wherever a person rejects on the website |
| Sending Brigalow to another address through a redirect or an outside answer | It doesn't follow redirects anywhere, and no answer from outside chooses an address. We checked this by reading the code |
| Two people pressing the same button at once, on every step that changes something | One counted each time, and the log had only that one |
| Installing a changed copy of Brigalow, or a changed image | **The guide didn't say which version to get, or how to tell that it's genuine. The database tools, which get the owner's password, were fetched by a name that can change.** Fixed: there's a code to compare, and the tools are one exact image |

We couldn't try Group Policy, Intune or 200 real computers. The new script's test runs on one real Windows computer in every build.

The thirteenth time, we ran builds through a bad week, and took the timestamp service and the database away in the middle of work. Then we tried to get a file signed as somebody who can edit a pipeline, used a stolen build identity, and left a way back as a departing administrator.

| What we tried | What happened |
|---|---|
| Taking the timestamp service away for over a minute, while files were being approved | **They failed after half a minute, for good. Each needed another upload and another approval.** Fixed: they wait with their approval, and were signed by themselves within half a minute of the service coming back |
| A build while that service was away | **Our first fix would have kept a build waiting for hours.** Now it ends in seconds with the reason, and the next one collected the file without sending it again. So does the older sending script, which says that the file needs a reviewer |
| Taking the database away for three minutes, with one file being checked, one just approved and two waiting | Everyone was told within three seconds. Nobody had to sign in again. The check started again by itself, and each file was signed once |
| Killing a build's computer half way, then starting the stage again | It carried on where the first had stopped, and nothing was sent twice |
| Sending an approved file again: from the same build, under another name, with one more space, and as a person | A reviewer had to decide each time. No approval counted for another request |
| A build trying to approve its own file | Refused |
| Cutting off a stolen build identity | Refused as soon as the server started with the new settings. **What it had already sent was still waiting for a reviewer, and no guide said so, or how to find it.** There's a procedure now, SOP 27 |
| A departing administrator who makes a second account an administrator, and keeps an API token | Blocking them stopped the token and the session at once. **The second account could unblock them, and the procedure for leavers didn't mention looking for one.** Searching the audit log for their name shows it. SOP 26 has that, and what to check in Azure and Entra ID |
| Trying to take back an approved file while it waited | **Nobody could, not even an administrator, so a file from a stolen build would have been signed as soon as the service was back.** Our own first fix caused that. Now whoever sent it, a reviewer or an administrator can stop it. The procedure for a stolen key also says to turn the key off before the vault is connected again |
| Finding what a stolen API token had sent | **The procedure said to search for its ID, and that finds nothing.** It now uses **See what it did**, before the token is turned off |
| Reading our own design again after the fix | **Two guides and a design decision still said that a file fails when the signing service's answer is lost.** They now say that it waits, and that the vault's log can show more signatures than Brigalow's |

Our timestamp service, sign-in and build system were stand-ins. We couldn't take a real key vault away. An automatic test uses a signing service that never answers, and the file waits, then is signed once it does.

The fourteenth time, we looked at what version 1.93 does to people already at work, because it lets an approved file wait for a day. Then we changed people's names and addresses, sent files over a line that drops, and changed people's rights while files were waiting.

| What we tried | What happened |
|---|---|
| Two versions of a script waiting for the timestamp service, the wrong one first and then the one that corrects it | **The corrected one was signed first, and then the wrong one counted as the newest. The corrected one's page said that a newer file existed.** Fixed: versions go by when they were approved or checked |
| 300 files waiting, and an urgent one sent as the service came back | All were signed within 100 seconds, each once, and pages opened as fast as ever. **The urgent one waited 55 seconds behind them.** Fixed: new work goes first, and it took 1 second |
| Choosing **Stop this file** at the moment it's signed, 12 times | Each ended one way: never signed, or signed and then stopped. The page, the API, the download and the audit log agreed every time |
| While files waited: blocking one's approver, taking another's role away, and blocking an author | The first two weren't signed, and their pages said why. The third had been approved by somebody who still could, so it was signed |
| Upgrading from 1.92 in the middle of an outage, with files that had failed and an older copy of the sending script | Files that had failed stayed failed and could be sent again. The older script stopped in half a minute, and said to run it again |
| Going back to 1.92 while files were waiting | **They failed there, and nothing had warned about it.** The upgrade procedure does now |
| An approver who marries and gets a new name and address | Their roles and approvals stayed. **Searching for the old name found nothing, and nothing recorded the change.** Fixed: the audit log has it, and finds what they did by either name |
| Giving a leaver's address to somebody new, when the leaver had only been taken out of the Entra ID group | The new person got none of the leaver's access. **But they got the leaver's emails about files to review.** Fixed: nothing is sent, and **Users** tells administrators to block the leaver |
| Changing the database password in only one place | The site stopped within seconds, the log said why, and it worked again after one restart with everyone still signed in. **The guide didn't list that cause.** It does now |
| A 3 MB script over a line that drops half way, the same one twice at once, and one that takes 44 seconds | Nothing was kept of the half. The two became two requests, and the slow one arrived whole |
| Stopping the server for an upgrade after those broken uploads | **One connection that had gone quiet kept it from stopping, for as long as we waited.** Azure would have killed it after 30 seconds, before it handed over the files it was checking. Fixed: it waits 8 seconds for requests that are under way |

The outage, sign-in and email were stand-ins on our own computer. We moved some waiting times forward in the database instead of waiting for hours.

The fifteenth time, we asked what the last two versions left open. Then we were a new author whose harmless scripts are refused, a service desk, and an auditor with scripts taken from computers. We also tried to get past a reviewer who's in a hurry.

| What we tried | What happened |
|---|---|
| Approving the corrected version first, and the file it corrects after it | **The wrong one counted as the newest.** Fixed: the one that was uploaded last does |
| Taking an approver out of the Entra ID group only, while a file they'd approved waited overnight for a service | **It would have been signed.** Fixed: it goes back to the reviewers, and another approver finished it |
| Hiding one harmful line in a tidy-up that indents 4,000 others | A person had to read it. **But the page said only that almost nothing matched the last version.** Fixed: it shows that one line, and counts the rest |
| 22 scripts that get their orders from somewhere else when they run: other scripts, modules, programs, a share, a text file, an alias | 21 went to a person. The other only lists the lines of a text file. **For some, the page didn't say that another file was involved.** Fixed: it says that the file isn't part of this one, and can change later |
| Pushing a harmful command 4,000 characters to the right in a small change | The page showed the command, and marked the finding as new |
| Being an auditor with scripts from computers: current, replaced, stopped, changed, an original and one approved by a person | Each was answered correctly by its fingerprint. **For a pile of them, the report didn't say who was behind each one.** Fixed: it does now |
| The same, after the signing key was turned off in an emergency | **Each file's own page said not to use it. The list, the spreadsheet and the Windows report said that it was fine.** Fixed in all three |
| A service desk with a good script that loads an unsigned one, and with a script whose certificate had ended without a timestamp, on real Windows | **The guide led to the wrong cause for both.** Both are in its table now, with the words Windows uses |
| A new author with a harmless script that's blocked, one with a typing mistake, an empty one and one saved the wrong way | Each page or message said why, and how to fix it. **Nothing said whom to ask if a rule was wrong.** The guide and **Help** do now |

The Windows messages come from a temporary Windows computer that GitHub lends our tests. The rest ran on our own copy, with made-up people and files.

The sixteenth time, we lived through the Monday after an outage, with 200 files that had waited over the weekend. We upgraded a copy with a history, dealt with a harmful script that was already in use, sent a module with two bad files in it, and came back from three weeks away.

| What we tried | What happened |
|---|---|
| 200 approved files that waited overnight, when the person who had approved them has left | All went back to the reviewers within half a minute. **Only the person who had left was told, and nothing said that the files had been approved before.** One reviewer would have had eight emails. Fixed: everyone who can approve them gets the reason in an email that covers them all, and the list says who approved each file and that it hasn't changed |
| An author who sends a correction while the first version waits overnight | **In the morning, the reviewers' list called the correction out of date, and not the first version.** Our own last version caused that. Fixed |
| Upgrading from 1.94 with files that had been approved in the wrong order | The two files that should change did, and no others. **Nothing listed them.** The upgrade procedure now has a comparison that does |
| Finding a harmful script from a copy, its other versions and the same code under another name, then stopping all three | Everything was found by the procedure in minutes, and searching the log for the incident number shows each step. **Two people who had downloaded it weren't told.** Fixed: they get an email that says so |
| Stopping the wrong file by mistake | It can't be undone, and the page says so beforehand. **The procedure didn't say what to do next.** It does now |
| A module of five files, with one blocked and one rejected | The page said that two weren't signed. **The download was called *signed* all the same, so somebody who was only given that wouldn't know.** Fixed: its name says "only 3 of 5 signed" |
| Coming back after three weeks, with a stand-in | What was approved, rejected and not reviewed in time was all there, with who decided and why |
| Two colleagues who approve each other's scripts | Nothing prevents it, and no document said so. The records showed it at once. **The access review didn't say how to look.** It does now, with a list that takes a minute |
| Old copies of `Get-SigningReport.ps1` with a list from version 1.95 | Its answers were right. For a key that was turned off, it says **Needs a reviewer**, and gives the real reason beside it |

This ran on our own copy, with made-up people and files. We moved some times in the database instead of waiting overnight.

The seventeenth time, we upgraded from 1.93 in the middle of an outage, went back and went forward again. We reviewed files from emails on a phone, and handed one team's scripts over to another.

| What we tried | What happened |
|---|---|
| Upgrading from 1.93 to 1.96, back and forward again, with files waiting, one sent back to the reviewers and one just approved | Nothing that was waiting got lost, and pages opened in every version. **A file on its first try to be signed when Brigalow stopped ended as "Signing was interrupted", and needed another upload and approval.** Fixed: it's tried once more |
| Rejecting the wrong file from a phone | **It couldn't be put right. The build that had sent it never sent that exact file again, and nobody was told what to do.** Fixed: the reviewer can say that it was a mistake |
| Opening links from emails on a phone: signed out, for a file somebody else had decided, and the same file in two tabs | After signing in, the right file opened. A decided one said so, and the second tab said that the choice wasn't used. Nothing was wider than the screen |
| The mail service being away while a file was stopped, one was about to close and others arrived | Everything came in one email once it was back, the most urgent first. **It didn't have the ticket numbers, so nobody could tell which request was urgent.** Fixed |
| A threat list naming a signed file that people had downloaded | Only administrators were told. Fixed: whoever has it is asked to wait |
| Looking for a rule that was loosened on the server and put back, as the access review does | The log had both changes. **They weren't under *Keys and settings*, where anybody would look.** Fixed, and the access review has a step for it |
| One team closing down and another taking over its scripts | Everything could be found, with who approved it. The new team could send the same originals, and heard about problems from then on. **No guide said how.** There's a procedure now, SOP 28 |

This ran on our own copy, with made-up people and files, and with stand-ins for sign-in, email and the timestamp service.

The eighteenth time, we started with what the last version changed. Then we replaced the certificate, moved a backup to an empty site, and connected Brigalow to a stand-in for the key vault that misbehaved.

| What we tried | What happened |
|---|---|
| Rejecting a file that a colleague had already rejected, then calling that a mistake | **The next reviewer saw only "by mistake", and not the colleague's reason. The log didn't say why it was taken back.** Fixed: the rejection that stands is shown, and a reason is needed |
| Killing Brigalow in the middle of signing, then blocking the person who'd approved the file | It went back to the reviewers and wasn't signed |
| Trying to stop a file in the ten minutes after such a restart | **Nobody could, and its page said that signing takes a few seconds.** Fixed |
| A threat list naming an address in 200 signed files, then taking it back | All 200 were blocked within 20 seconds, and each person got one email. **Its subject was only "100 updates from Brigalow". Afterwards the files stayed blocked, still said that they were on the list, and nobody was told.** Fixed: an administrator decides, and everyone hears |
| A key vault that signs with the wrong key, repeats an old signature, sends half an answer, a web page, nothing or a cut-off signature, refuses, is too busy or fails | All nine were refused, and the files waited. Each was signed once the vault was well |
| A vault that takes 4 seconds, or longer than Brigalow waits | 12 files were signed in 17 seconds. With the slower one, they waited. The site stayed quick |
| A vault with a different key than before | Nothing was signed |
| The health check while the vault is away | **It fails, so Azure would close the whole site, although files are kept waiting for exactly this.** Fixed: Azure now only asks whether Brigalow is running. We haven't seen that on Azure |
| Replacing the certificate by the guide | Old and new files worked. **The guide said to wait until every computer had the new certificate, and not how to find out.** It does now |
| A backup on a new site with an empty key store | Everything was there, and old signed files still downloaded. Nothing could be signed until it had a new key. **No guide covered losing the whole environment.** One does now |
| 16 more scripts that people, the checks and PowerShell might read differently: other encodings, broken characters, lines of 600,000 characters, odd line breaks, and endings that run into the signature | Five weren't accepted and three were blocked. Seven went to a reviewer, with the hidden command on the page. The other was harmless, and was signed. PowerShell itself found no command that the page didn't show |
| Having an old version signed again under another name, and giving that copy the current one's name | Under its own name, it went to a reviewer. Under another it was signed, because nothing in it was risky. **`Get-SigningReport.ps1` then called the renamed copy current.** Fixed: it says which name it was signed under |

The key vault, threat list, sign-in and email were stand-ins on our own computer.

After that, we set up a new site as somebody who has never dealt with a certificate.

| What we tried | What happened |
|---|---|
| Finding out where a certificate comes from, with only our guides | **They said to send the request to your certificate authority, and not who that is, how to choose one or what to ask for.** Fixed: there's a guide, a Help page and a list on **Keys** that shows what's next |
| Getting a certificate from Microsoft's own authority on Windows Server, with a request from Brigalow | It issued one. **Its files aren't always text, and people had to turn them into text and paste them in the right order.** Fixed: choose the files as they are |
| Loading each file that Windows made, and files with mistakes: a certificate for websites, only the root, one with a private key in it, and one from an authority the server didn't know | The right ones loaded. Each of the others was refused, with the reason and what to do |
| Doing everything else in the browser, up to the first signed script | It was signed, and `brig verify` accepted it with Microsoft's root. **Two things would have stopped a beginner:** nothing said that Brigalow needs the root first, and the Windows team had no files to send out. Both fixed |

We couldn't try a certificate template, which needs a Windows domain, or a commercial authority.

The nineteenth time, we went through that first day again with an authority that makes mistakes. Then we attacked the set-up, did an auditor's job, and took only the key vault away.

| What we tried | What happened |
|---|---|
| 19 answers from an authority: for a website, for encryption, for nothing in particular, for an older request, for somebody else's key, ended, not started, signed with SHA-1, from an issuer with a short key or that had ended, a `.pfx`, a `.pfx` called `.cer`, an email, the request itself, only the issuer, and the right one alone, in the wrong order, with a person's name or ending in nine days | No wrong one could be activated. **Seven gave a vague or misleading answer, and the last two loaded without a word.** Fixed: each says what's wrong and what to ask for |
| Leaving it for two weeks, while a second custodian started as well | **Nothing said that a request had been sent, by whom or for which key.** Fixed |
| Loading another certificate after a colleague had checked the right one, and before they activated it | **They activated the other one, for good. The log said only that a certificate had been loaded.** Fixed: only the one they looked at can be activated, the log has its name and fingerprint, and everybody who looks after keys gets an email |
| Adding an issuer with the right name but the wrong key | It gave no trust. **It would have been kept, and offered for every computer.** Fixed |
| Accounting for signed scripts picked at random, after the rules had changed twice | Who sent and approved each was clear. **Which rules applied that day had to be worked out from the log.** Fixed: it's on the page and in the spreadsheet |
| Two colleagues who only approve each other's files | **Seeing it took a spreadsheet and a script.** Now there's a page. It shows numbers, and says when they're normal |
| Letting people use files again after a threat list took its entry out, when a reviewer had stopped one of them for another reason | The stopped one stayed blocked, and its page said why. **The log said that people could use it again.** Fixed |
| The key vault being away, with the site in use | Everybody could sign in, read and approve. Pages said what was waiting and why. The waiting files were signed half a minute after it came back |

The authority and the key vault were stand-ins on our own computer.

The twentieth time, we did the jobs that come after signing: rolling out a project, helping somebody whose script won't run, and finding every copy of a harmful one. Then we lied about a change, and altered the lists an auditor gets.

| What we tried | What happened |
|---|---|
| A project of 40 scripts that load each other, with three rejected | **The folder said "37 signed" and offered them. Two of those load a rejected file, so they'd have stopped part way, and nothing said so.** Fixed |
| Finding every copy of a harmful script, by SOP 4 | One search for the harmful line found all four files under both names, and everybody who had one got one email. **Who had each file was on four separate pages.** Fixed: it's in the spreadsheet |
| Changing one letter in a spreadsheet or report before the auditor gets it | **You could only tell by downloading your own and comparing.** Fixed: the audit log has each one's fingerprint |
| Reading the rules of the day for files signed before Brigalow kept them | **The spreadsheet left them empty, which could mean anything.** Fixed: it says **Not known** |
| Calling a change "a typo in a comment", with one harmful line among 2,000, far to the right in a very long line, or with every other line changed too | Each went to a person, and the harmful line was named near the top of the page, not only in the code |
| Approving from an old tab after losing the role | The file wasn't signed |
| Counting who approves whom with 3,000 files, and after a name changed | The numbers were right, in under a second. Reviewers and authors can't open it |
| Modules, files in the folder above, `.cmd` files and an upload that somebody gave up on, in the same kind of project | A review of our first fix found that it missed some of these, and warned about others for nothing. Fixed before it was released |

The people, scripts and shares were made up, on our own computer. We only read the help desk's table for scripts that won't run, and didn't use a Windows computer this time.

The twenty-first time, we upgraded in the middle of the work and went back, played somebody who uploads twice a year, and let an administrator cheat for ten minutes.

| What we tried | What happened |
|---|---|
| Upgrading from 1.90 to 1.101 with files waiting for a reviewer and a folder half sent, then going back, and forward again | Nothing was lost. One approved file that waited for the timestamp service failed on the old version, as the guide says. **The guide didn't say beforehand what going back keeps.** Now it has a table |
| Scripts that start each other with `powershell -File`, `Start-Process` and jobs, in a project with a rejected file | **The page said nothing about them, so it looked complete.** Fixed. Where the name isn't written in the script, it says that it can't tell |
| An administrator makes a friend an approver, who approves one file, and takes the role back | Both changes were in the audit log. **Nothing on the file's page or in the spreadsheet pointed there.** Fixed |
| Letting scripts through without a person for a minute, by the server's settings, and putting the rule back | The log had both changes. The file's page and the spreadsheet had the rule of that minute, and now the page says that it has changed since |
| A review of our fixes | **The new finding would have repeated a password from a `powershell -File` line.** It only has the script's name now. The review also found a switch that hid a script, and wording that was wrong for somebody who was only blocked. Fixed before release |
| Searching for a spreadsheet's fingerprint in capitals, in groups, with colons, or with the rest of the line | **Only capitals and spaces around it worked. The others said "Nothing matches", which looks as if somebody altered the file.** Fixed |
| A spreadsheet that Excel only opened and saved | It isn't found, because it isn't the same file. **The page didn't say that this proves nothing.** Fixed |
| 3,000 signed files with 25,000 downloads | The spreadsheet took a second. The longest list of people had 2,456 characters. One that would be too long for Excel now says that it goes on |
| Activating a key from a page that was left open overnight | It asked them to sign in, and nothing was activated. **It didn't say so, and then took them to the Overview.** Fixed: they're back on the key's page, and choose **Activate key** again |
| The same page, after a colleague had loaded another certificate | Nothing was activated, and the page said why |
| An old tab and an old email link, after losing the role | Nothing was saved, and the page named the role. The links said **Page not found**. With no role at all, people are told how to ask |
| Certificates that end in 61, 59, 29, 13, 6 and 1 days | **Keys** showed the days for each. The key in use led to an email to the custodian and the administrator |
| Scripts in eight encodings, a Word file called `.ps1`, and names of up to 300 letters | Those that Windows would misread were refused, with what to do. **The Word file got advice about encoding, and the long name was told to use other letters.** Fixed |
| Coming back to a rejected file by an old email | **Its page said to upload it again, though a corrected one had been signed since.** Fixed: it links to the newer one |
| Another file under an approved name and ticket, an approval of the old version's page, and approving a file its author had withdrawn | The other file waited for a decision of its own. The rest was refused |

For the certificates, we looked at who was told, and not at a Windows computer that doesn't trust the new one yet. An earlier test did that, under *Replacing the signing key without stopping*.

The twenty-second time, we played a client's first month after going live, when nobody from outside helps: a new administrator with only these documents, a team that moves 60 scripts through Azure DevOps, and a developer on leave. Then we upgraded from 1.102.

| What we tried | What happened |
|---|---|
| A project signed with the rules of 1.101, where three scripts start a rejected one with `Start-Process`, as a job and with `powershell -File` | **On 1.102, its page gave no reason to doubt two of them. For the third, it said that the name isn't written in the script, though it is.** On 1.103, the page named all five scripts that start something |
| A reviewer has those checked again | It took 7 seconds. All three then said which rejected script they load. One that opens Notepad was cleared, and one with a hidden name still says that Brigalow can't tell. The signatures, the approvals and what the first checks found were exactly the same. The author couldn't do it |
| The same project, left alone until the daily look | It cleared up by itself |
| 60 scripts in one build | 40 were signed at once, 15 went to a reviewer and 5 were blocked. The build's log and summary named each of those 20, with the line. After fixes, a second build sent only 5 files, and a third sent none |
| A developer opens a link from the build's log | **It said *Page not found*, with nothing about why.** Only reviewers, auditors and administrators can open what a build sent. Now the page and the guides say so |
| Two new approvers choose **Review the next file** at the same time | **Both got the same file, and neither could tell.** Fixed: the second one gets another file, and the page says who has it open |
| Nobody is an approver yet, and a build's files are waiting | The administrator got one email. **It named one file, and not what to do about it.** Fixed. Once there were two approvers, each got one email about the build, not 15 |
| The wrong person was made an approver, approved three files, and lost the role again | SOP 2 found all three in two steps |
| A manager asks what happened in December | **Only signed files could be counted for a month.** Rejected and blocked ones couldn't. Fixed with **Numbers for a period**. Its rows added up to the 83 uploads in the database |
| An urgent script waits for an answer from somebody on leave, and a colleague sends the same file | The colleague's was approved and signed. **The first one stayed on the reviewers' list, and nothing said that the same file had been signed.** Fixed, and the *User Guide* now has the steps |
| A review of our fixes, before release | **The first version missed `start-process` typed in small letters, and would have tried again without a pause while the database was failing.** It also told reviewers to mention a colleague's file to the author. Fixed, with three smaller things |

The sixty scripts, the people and Azure DevOps were stand-ins on our own computer. The build ran the real sending script. We didn't use a Windows computer this time.

After that, we looked for three new ways to get an altered or unread script signed.

| What we tried | What happened |
|---|---|
| A person approves a script that deletes the folders a module names. Then its author changes only the module, from `C:\Temp\Old` to `C:\Data` | **The changed module was signed with nobody reading it, and nothing on the approved script's page said so.** Our guide even asked reviewers whether the other file was signed, as if that were enough. Fixed: a person has to read the change, and reviewers see which files nobody has read |
| A review of that fix | **It found several ways round the first version,** such as a manifest that names another module, a settings file, and the same bytes signed earlier in another folder. Fixed before release |
| 30 scripts that Windows PowerShell 5.1 reads differently from the PowerShell 7 that checks them: older short names, version switches, and numbers and words that only one of them knows | Every one that could change something went to a person. The rest stop with an error on 5.1, or only read. We went by how 5.1 is documented, and didn't run them on it |
| 594 scripts that need a person, sent as `.psm1` and `.psd1` instead of `.ps1`, because a signature doesn't cover a file's name | All of them still needed a person |

With 5,000 approved scripts in a project, looking for one that uses a changed file took a fifth of a second.

We ran these ourselves, with AI tools, against a copy on our own computer. For the installation we used a stand-in for Azure, and for sign-in a stand-in for Entra ID. They don't replace an independent security test.

# What we found and fixed

| What we found | What we did |
|---|---|
| Windows called our installer `2976fd.msi` when it asked an administrator to allow it | Brigalow now puts the file's name in an installer's signature |
| A small installer said it installs "0.0 MB" | It now shows KB |
| Windows asks everyone before a downloaded program runs, even a signed one | Our guides and Brigalow's help now say to clear the download mark before sharing |
| A form that shows when a workbook opens gives an error as Excel leaves Protected View | Excel does the same with the unsigned original, so signing isn't the cause. Clearing the download mark avoids it |
| Notepad, Visual Studio Code and Git can break a signed script by changing its line endings | Brigalow now warns people and build pipelines when they upload a script this could happen to, and says how to fix it. Our guides also cover Git |
| Edge holds back signed files until someone chooses to keep them, and our guides didn't say so | They do now, with pictures |
| Windows warned about every program on the file server, and didn't show who signed it | Our guides now say to tell Windows the server is on your own network |
| Excel and PowerPoint ran unsigned add-ins that were already installed, with the macro settings we recommended | The *Administrator Guide* now adds the policy that stops them, and SOP 19 tests it |
| PowerShell 7 ignores the usual setting, and 7.7.1 has a fault | Our guides and Brigalow's help now say what to do |
| Reviewers couldn't tell two pipelines from the same organisation apart | Brigalow now shows a GitHub pipeline's repository |
| The audit log didn't mention pipelines that were refused | It does now, with the reason |
| A refused pipeline that sent only a fingerprint could add up to 600 entries a minute | It now has the same limits as the others: once an hour for each reason, and 50 an hour in all |
| **A risky script could be signed without a reviewer.** Our check listed dangerous methods, so it missed others, and it could mistake a real Windows command for a function in the script | Fixed on 25 December 2026. Only commands, methods and changes known to be harmless pass now. Short scripts with known answers test it in every build. On the live site, two harmless copies of the tricks went to a reviewer. We rechecked the 27 scripts it had signed by itself. One would now need a reviewer, and it was our own test. On Windows 11 we confirmed that PowerShell runs its own command even when a script defines one with the same name |
| **A script could hide where a path led, or bring in other code.** Four separate attempts found about 30 ways to get a script signed that should have gone to a person. Most made a computer contact another one, which gives away proof of someone's password | Fixed on 25 and 26 December 2026. We turned the check around, so it only accepts plain PowerShell and sends the rest to a person. About 1,000 short scripts and formatting files now test it in every build, including every trick we were shown. All 252 scripts from our load tests are still signed without a person. We also rechecked the scripts our live site had signed by itself. None used a trick |
| A script signed without a reviewer could send hidden orders to the window, such as changing what's been copied, or change settings that later commands in the same window obey | A fifth attempt found this on 26 December 2026. A character made from a number has to be one people can see, and nothing a script sets may outlive it. A script can still show whatever is in a file it reads, as `Get-Content` always has |
| A PowerShell module with formatting files (`.ps1xml`) wouldn't load with `AllSigned` on, even when all its scripts were signed, because Brigalow couldn't sign those files | It can now, and a person always approves them. On Windows Server 2025, a module with all its files signed by Brigalow loaded in Windows PowerShell 5.1 and PowerShell 7. `docs/proof/formatting-files` has the results |
| Stopping one bad signed file meant stopping everything signed with the same certificate | Brigalow now makes a block list for App Control that names only that file. On real Windows, the program didn't run, the installer didn't install, the script was restricted, and other signed files weren't affected. `docs/proof/block-list` has the results |
| Our first block list had the wrong value for every file, so Windows would have ignored it. Our own test on Windows missed that | A reviewer of our own found it before release. The test now uses exactly what Brigalow puts on the list |
| Stopping a signed file left identical copies of it available, and the same file could be signed again | Two reviewers of our own found this before release. A stop now covers every copy, for good |
| Nothing told us when a signed file would no longer pass, so we had to recheck them by hand | Brigalow now does that every day, and asks a person to read any that would need one |
| Our first version of that could be held up by one bad file, could lose a malware match, and let someone approve a file their own token had uploaded | Two reviewers of our own found these and others before release. All are fixed, with tests |
| **Some hidden or harmful content wasn't blocked, or wasn't compared with threat lists.** Hundreds of small findings could turn "Blocked" into "Needs review", and some hidden PowerShell commands and disguised addresses were missed. Macros and programs always went to a person | Fixed on 25 December 2026, with a test for each. Two reviewers checked the changes first and found ten mistakes in them, which we also fixed |
| An installer signed on the first day couldn't be downloaded later, because we'd changed what its signature covers | Only that one test file was affected. Upload it again. Tests now fail if what gets signed ever changes, for any kind of file |
| The signing report lost a share's name, and followed links inside a share in PowerShell 7 | We found both by using a real share. Both are fixed, and tested on Windows with every change |
| Our first version of folders could make a half-sent folder look finished, and could lose a "Signed" result when someone sent the folder again | Two reviewers found these before release. Both are fixed, with tests |
| Three steps in our Windows guides were wrong or incomplete. PowerShell 7's policy script fails in Windows PowerShell, Edge's setting has to be on one line, and `NotTrusted` wasn't explained | We fixed them, and added pictures of each setting |
| A big folder could lose files because a container never started, or a timestamp service didn't answer once | Brigalow now tries again. A failed check still never counts as a clean one |
| A restart lost every file being checked. They stayed at **Checking** and then failed | The checks now start again by themselves |
| Our first version of *What changed* could mislead a reviewer. It didn't say when nobody had read the earlier version, or that cells in a workbook weren't compared | A reviewer of our own found this before release. It now says so |
| A script with a password, a cloud key or a database login written in it could be signed with nobody reading it | We found this on 28 December 2026. Brigalow now points out ones it recognises, and a person has to look. It never repeats the password. The daily check gives scripts it signed earlier to a reviewer too |
| In our first Windows sandbox, a script could print a line that looked like PowerShell saying it had run a command | A reviewer of our own found this before release. Only PowerShell's own words count now, and it's one of the tests |

While updating these documents, we also found that a file waiting more than 30 minutes behind others was given up on. Brigalow now lets it wait.

![Tick Unblock to clear the download mark](../proof/windows-lab/clear-download-mark.png){.part width=7cm}

# What we haven't tested

| Not tested | What to do |
|---|---|
| **Security, by an outside company** | Arrange a test of your own set-up before you rely on it |
| In Microsoft 365 Apps: Word, PowerPoint presentations, downloaded files, and saving or changing a signed file | Follow SOP 19 on a computer with a licence |
| 32-bit Office, and versions before 2024 | Follow SOP 19 with your version |
| App Control sent out by Group Policy or Intune | Test it on a few computers in audit mode first |
| App Control with your own rules | Ours was Microsoft's example. A real policy needs its own design |
| Programs and installers from other makers, on Windows | We wrote ours for the test. `osslsigncode` also checked signatures we put on the real 7-Zip ones |
| Azure DevOps Server, and Azure DevOps with agents on Windows or Linux | Start with one harmless script |
| gitlab.com, and build systems other than GitHub, GitLab and Azure DevOps | With a token, the commands are the same. Test a short-lived identity with yours first |
| Real use with a screen reader, voice control or magnifier | Ask people who use them to try it first |
| Browsers other than Edge | Try yours. The warnings will differ |
| Installing on a subscription that has never used Azure's container service | The tool turns it on. If every script says **Couldn't finish**, see *When something goes wrong* in the *Azure Deployment Guide* |
| Heavy use by many people | One person sent 120 files at once. Try your own busiest day |

# Check it yourself

Everything here is in the repository, in `docs/proof`. Each folder has a `README.md`, and most have a results file.

| Folder | What's in it |
|---|---|
| `trial-installation` | A whole installation by the guide, with recovery, on one page |
| `clean-install` | A second installation by the guide, a restore, and an upgrade from 1.105 |
| `windows-lab` | The five computers, with pictures of each result |
| `folders` | Sending a whole folder |
| `key-change` | Replacing the signing key without stopping |
| `windows-11` | Windows 11 and PowerShell 7 |
| `downloads-and-changes` | Downloading, saving and changing signed files |
| `office-macros` | Every macro test in Office 2024, with pictures |
| `microsoft-365-apps` | Macros in Microsoft 365 Apps on Windows 11 |
| `app-control` | How we built the App Control policy |
| `azure-australia-east` | Signed files you can check on your own computer |
| `azure-artifact-signing` | The same, signed by Microsoft's service |
| `signing-report` | The report on a file share, with pictures |
| `gitlab` | Pipelines on a real GitLab server, with no password |
| `azure-devops` | Signing a whole repository from Azure DevOps |
| `github-workflow` | Signing every script in a repository from GitHub |
| `vs-code` | Signing from Visual Studio Code |
| `formatting-files` | Signing a module's `.ps1xml` files, and loading it with `AllSigned` on |
| `group-policy` | Setting up certificates and `AllSigned` with Group Policy, with pictures |
| `checking-again` | The daily check of files that are already signed |
| `block-list` | Stopping one signed file with App Control |
| `windows-sandbox` | Trying scripts on Windows before they're signed |
| `pipeline` | Real GitHub pipelines, with and without a password, and the signed copies they downloaded |
| `operations` | The audit log, Sentinel, backups, passwords and email |

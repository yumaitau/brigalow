# Solution Design 5 - The script portal

## 5.1 From upload to download

![Every state an upload can be in](images/states.png)

*Figure 1. Every state an upload can be in*

The picture shows scripts. An Office file, program or installer never goes straight from **Checking** to **Signing**.

| State | On the page | Moves on when |
|----|----|----|
| `scanning` | Checking | The sandbox reports, or fails |
| `blocked` | Blocked | Never |
| `awaiting_approval` | Needs review | Enough people approve, one rejects, its author withdraws it, or time runs out |
| `signing` | Signing | The HSM and timestamp service answer. If one is away, the page says which, and builds are told `awaiting_approval` with the reason in `waiting_for` |
| `signed` | Signed | Never |
| `rejected` | Rejected, or Withdrawn if the author took it back | Never |
| `expired` | Not reviewed | Never |
| `failed` | Couldn’t finish | Never. The person uploads it again |

## 5.2 Limits

| Limit | Value |
|----|----|
| File types | `.ps1`, `.psm1`, `.psd1` and `.ps1xml`. Office files with macros, and `.exe`, `.dll`, `.ocx` and `.msi` files, if they’re turned on. Administrators can limit these for each person |
| File size | 20 MB, or 50 MB for a program or installer |
| Upload size and count | 100 MB and 20 files. A folder can have 1,000 files, sent one at a time |
| Uploads being received at the same time | 2\. Others wait their turn |
| Files being checked, or waiting to be, for each person | 50 |
| What one person or build can send | 5 GB in 24 hours, unless whoever runs the server chooses from 1 to 1,000. Files sent with an API token count towards whoever made it |
| Reviewers’ list | 5,000 requests, soonest deadline first. After somebody’s first 20, the rest of theirs come after everyone else’s |
| Files being checked at the same time | 6 on Azure, and 3 elsewhere, unless you change it. Folders use two thirds of the places. A program or installer uses them all, because checking one holds a few copies of it in memory |
| Checks an hour | About 300. That’s how many containers Azure lets a subscription create, unless Microsoft raises it. After that, files wait |
| Time a file can wait to be checked | No limit. If a restart interrupts its checks, they start again |
| Time to start a sandbox | 3 minutes. After that, Brigalow starts another, up to three in all |
| Time a script may run | 45 seconds |
| Findings kept | 200, most serious first |
| Source shown on one page | 5,000 lines |
| Inside an Office file | 5,000 parts and 200 MB once unpacked, 20 MB of macro project with 10,000 parts, and 10 MB of code |
| Inside an installer | 10,000 parts, 100,000 rows in each table, and 50 MB of text in the tables Brigalow reads, counting a text each time a row uses it. A new upload over a limit isn’t accepted. Its page shows up to 5,000 files and 5,000 Windows settings, and counts the rest. If it holds more than 400 MB once unpacked, the malware scan can’t finish and it isn’t signed |

## 5.3 The checks

This is how a script is checked. Office files, programs and installers get the same malware scan, threat lists and ATT&CK links. The sections below say what’s different for them.

![How a script is checked](images/scan.png)

*Figure 2. How a script is checked*

| Check | How | What it reports |
|----|----|----|
| Malware | ClamAV, with its list of known malware built into the image | The name of any match, and whether the scan finished |
| Code | PowerShell’s own parser, then about 30 rules | Findings, each with a line number |
| Threat lists | Finds every domain, address and link, including simply hidden ones, and compares them and the file with your feeds | Whether anything matched, what was compared, and with which lists. For an Office file, it compares only addresses in the macros and forms. For a program or installer, it compares the web addresses it can read |
| MITRE ATT&CK | Links each finding to the techniques it’s related to | Technique numbers. They never change the result |
| Behaviour | Runs it as an ordinary user with no network, and records system calls | Programs started, files written or deleted, connections tried, and commands the sandbox doesn’t have |

Data files (`.psd1`) are parsed and scanned but not run. Nor are formatting files (`.ps1xml`). Brigalow takes the code out of one and reads it with the same rules, and a person always approves it.

## 5.4 Office files with macros

This is off unless you set `macros = true` for a project. Then the portal also accepts `.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`, `.ppam` and `.ppsm`. They use the same page, malware scan, threat lists, approvals and audit log as scripts. This is what differs:

| Step | What happens |
|----|----|
| **Read** | Brigalow reads the file itself and strictly. If any part could be understood in two ways, it refuses the file, because Office might understand it differently |
| **Refuse** | Older formats, files with a password, Excel 4.0 macro sheets, documents already signed as a whole, and files with no macros. The page says what to do about each |
| **Scan** | ClamAV scans the file in a new container. It isn’t opened or run there, because the sandbox is Linux and has no Office |
| **Look for risks** | Almost 30 rules look at the code and the file: macros that run by themselves, start programs, use the internet or hide text, hidden modules, and links to other files |
| **Say what it can do** | Fixed rules list what the code can do in plain words, what they can’t tell, and what they didn’t recognise. It’s for the reviewer to read, and decides nothing |
| **Review** | A person decides unless the checks block the file, even if nothing was found. They see all the code, with the line numbers Office’s editor shows, and the plain English text Brigalow finds in forms. Pictures and other data in a form are signed but not shown |

A reviewer who downloads the code gets a text file, never the Office file, so nothing they open can run.

## 5.5 Programs and installers

This is off unless you set `programs = true` for a project. Then the portal also accepts `.exe`, `.dll`, `.ocx` and `.msi` files. They use the same page, malware scan, threat lists, approvals and audit log as scripts. This is what differs:

| Step | What happens |
|----|----|
| **Ask** | The uploader has to say where it came from, or the upload is refused. The answer is kept with the file and in the audit log |
| **Refuse** | Files that are already signed, so that Brigalow never replaces a maker’s signature. Also drivers, patches, transforms, files that aren’t what their name says, and other formats such as `.zip` and `.msix`. The page says what to do about each |
| **Scan** | ClamAV scans the file in a new container, and unpacks an installer to look inside. It isn’t run there, because the sandbox is Linux |
| **Read** | Brigalow’s server reads the file itself, not the sandbox. The code that does it is written in safe Rust, checks every number before using it and stops at fixed limits. Every build tests it with damaged files. What it reads is saved, so opening the page never means reading the file again |
| **Look for risks** | About 25 rules. For a program, they look for a missing maker, a well-known maker’s name without its signature, packed code, extra data on the end, and signs that it can change other programs, watch keys, add services or use the internet. For an installer, they look at everything it runs, and at services, start-up entries, added certificates and files kept outside it |
| **Block** | Malware or a threat list match, as for scripts. An installer is also blocked if it would run a hidden PowerShell command, download code and run it, use a tool often misused to load malware, change Microsoft Defender, or make Windows start one program in place of another. Text inside a compiled program never blocks it, because it may only be a message |
| **Review** | A person decides unless the checks block it, even if nothing was found. They see what the uploader said and what the file says about itself. For an installer, they also see every command and script it runs, and its services, settings, files and web addresses |

A reviewer can download a copy to test on a spare computer. Its name ends in `.unsigned`, so it can’t be started by accident.

> **Note:** **Signing an installer doesn’t sign the files inside it,** and apart from the malware scan, Brigalow doesn’t check them. Get the program signed first, build the installer with the signed copy, then get the installer signed.

## 5.6 The verdict

| Evidence | Result |
|----|----|
| Malware, a match with a threat list, or any other high finding | **Block** |
| Any medium finding, any recorded behaviour, a run that didn’t finish, or a command the sandbox doesn’t have | **Review**. You can choose to trust 40 Windows commands that only read, or to have a person read every script |
| An Office file, program or installer with no high finding | **Review**, always |
| A script with only low findings, or none | **Sign** |
| The report is missing, late, too large, or doesn’t match this file | **Fail.** Nothing is signed |

The report must carry the random number Brigalow made for this scan and the file’s exact fingerprint. An old or swapped report is refused.

## 5.7 After a file is signed

![How threat lists are used](images/threat-flow.png)

*Figure 3. How threat lists are used*

Brigalow keeps a note of what each file mentions. When a threat list changes, it compares signed files again. A match stops downloads, adds an audit entry, and emails administrators and whoever has a copy. It can’t reach copies that are already on computers. If the list takes the entry out again, the files stay blocked until an administrator says why it was wrong.

Each day, Brigalow also checks the signed files it still keeps against its newest rules and list of malware. One sandbox scans up to 100 at once and reads the scripts. It never runs them. Brigalow reads the macros and programs itself.

Brigalow can’t reach copies on computers, but it can make a **block list** for App Control for Business. That names exactly the files that are now blocked, so nobody has to stop trusting the certificate and everything else signed with it. Stopping a file covers every signed copy of it, and Brigalow won’t sign the same file again.

| What it finds | What happens |
|----|----|
| Malware, or something that’s always blocked | **Now blocked.** Nobody can download it. Administrators, its owner and whoever uploaded it get an email |
| Nothing, but a person decides nobody should use it | **Now blocked,** with their reason. They can be an administrator, a reviewer, whoever uploaded it or its owner |
| A script it signed by itself, which would now go to a person | **Needs a reviewer.** It can still be downloaded. A reviewer reads it, then says it’s fine or stops it |

## 5.8 Rejections and other explanations

Every finished upload shows a panel that says what happened, why, who decided, when, and what to do next. A rejection can’t be saved without a reason of up to 1,000 characters. Decisions are stored in a table that can only be added to.

# Test Evidence 13 - What we found and fixed

| What we found | What we did |
|----|----|
| Windows called our installer `2976fd.msi` when it asked an administrator to allow it | Brigalow now puts the file’s name in an installer’s signature |
| A small installer said it installs “0.0 MB” | It now shows KB |
| Windows asks everyone before a downloaded program runs, even a signed one | Our guides and Brigalow’s help now say to clear the download mark before sharing |
| A form that shows when a workbook opens gives an error as Excel leaves Protected View | Excel does the same with the unsigned original, so signing isn’t the cause. Clearing the download mark avoids it |
| Notepad, Visual Studio Code and Git can break a signed script by changing its line endings | Brigalow now warns people and build pipelines when they upload a script this could happen to, and says how to fix it. Our guides also cover Git |
| Edge holds back signed files until someone chooses to keep them, and our guides didn’t say so | They do now, with pictures |
| Windows warned about every program on the file server, and didn’t show who signed it | Our guides now say to tell Windows the server is on your own network |
| Excel and PowerPoint ran unsigned add-ins that were already installed, with the macro settings we recommended | The *Administrator Guide* now adds the policy that stops them, and SOP 19 tests it |
| PowerShell 7 ignores the usual setting, and 7.7.1 has a fault | Our guides and Brigalow’s help now say what to do |
| Reviewers couldn’t tell two pipelines from the same organisation apart | Brigalow now shows a GitHub pipeline’s repository |
| The audit log didn’t mention pipelines that were refused | It does now, with the reason |
| A refused pipeline that sent only a fingerprint could add up to 600 entries a minute | It now has the same limits as the others: once an hour for each reason, and 50 an hour in all |
| **A risky script could be signed without a reviewer.** Our check listed dangerous methods, so it missed others, and it could mistake a real Windows command for a function in the script | Fixed on 25 December 2026. Only commands, methods and changes known to be harmless pass now. Short scripts with known answers test it in every build. On the live site, two harmless copies of the tricks went to a reviewer. We rechecked the 27 scripts it had signed by itself. One would now need a reviewer, and it was our own test. On Windows 11 we confirmed that PowerShell runs its own command even when a script defines one with the same name |
| **A script could hide where a path led, or bring in other code.** Four separate attempts found about 30 ways to get a script signed that should have gone to a person. Most made a computer contact another one, which gives away proof of someone’s password | Fixed on 25 and 26 December 2026. We turned the check around, so it only accepts plain PowerShell and sends the rest to a person. About 1,000 short scripts and formatting files now test it in every build, including every trick we were shown. All 252 scripts from our load tests are still signed without a person. We also rechecked the scripts our live site had signed by itself. None used a trick |
| A script signed without a reviewer could send hidden orders to the window, such as changing what’s been copied, or change settings that later commands in the same window obey | A fifth attempt found this on 26 December 2026. A character made from a number has to be one people can see, and nothing a script sets may outlive it. A script can still show whatever is in a file it reads, as `Get-Content` always has |
| A PowerShell module with formatting files (`.ps1xml`) wouldn’t load with `AllSigned` on, even when all its scripts were signed, because Brigalow couldn’t sign those files | It can now, and a person always approves them. On Windows Server 2025, a module with all its files signed by Brigalow loaded in Windows PowerShell 5.1 and PowerShell 7. `docs/proof/formatting-files` has the results |
| Stopping one bad signed file meant stopping everything signed with the same certificate | Brigalow now makes a block list for App Control that names only that file. On real Windows, the program didn’t run, the installer didn’t install, the script was restricted, and other signed files weren’t affected. `docs/proof/block-list` has the results |
| Our first block list had the wrong value for every file, so Windows would have ignored it. Our own test on Windows missed that | A reviewer of our own found it before release. The test now uses exactly what Brigalow puts on the list |
| Stopping a signed file left identical copies of it available, and the same file could be signed again | Two reviewers of our own found this before release. A stop now covers every copy, for good |
| Nothing told us when a signed file would no longer pass, so we had to recheck them by hand | Brigalow now does that every day, and asks a person to read any that would need one |
| Our first version of that could be held up by one bad file, could lose a malware match, and let someone approve a file their own token had uploaded | Two reviewers of our own found these and others before release. All are fixed, with tests |
| **Some hidden or harmful content wasn’t blocked, or wasn’t compared with threat lists.** Hundreds of small findings could turn “Blocked” into “Needs review”, and some hidden PowerShell commands and disguised addresses were missed. Macros and programs always went to a person | Fixed on 25 December 2026, with a test for each. Two reviewers checked the changes first and found ten mistakes in them, which we also fixed |
| An installer signed on the first day couldn’t be downloaded later, because we’d changed what its signature covers | Only that one test file was affected. Upload it again. Tests now fail if what gets signed ever changes, for any kind of file |
| The signing report lost a share’s name, and followed links inside a share in PowerShell 7 | We found both by using a real share. Both are fixed, and tested on Windows with every change |
| Our first version of folders could make a half-sent folder look finished, and could lose a “Signed” result when someone sent the folder again | Two reviewers found these before release. Both are fixed, with tests |
| Three steps in our Windows guides were wrong or incomplete. PowerShell 7’s policy script fails in Windows PowerShell, Edge’s setting has to be on one line, and `NotTrusted` wasn’t explained | We fixed them, and added pictures of each setting |
| A big folder could lose files because a container never started, or a timestamp service didn’t answer once | Brigalow now tries again. A failed check still never counts as a clean one |
| A restart lost every file being checked. They stayed at **Checking** and then failed | The checks now start again by themselves |
| Our first version of *What changed* could mislead a reviewer. It didn’t say when nobody had read the earlier version, or that cells in a workbook weren’t compared | A reviewer of our own found this before release. It now says so |
| A script with a password, a cloud key or a database login written in it could be signed with nobody reading it | We found this on 28 December 2026. Brigalow now points out ones it recognises, and a person has to look. It never repeats the password. The daily check gives scripts it signed earlier to a reviewer too |
| In our first Windows sandbox, a script could print a line that looked like PowerShell saying it had run a command | A reviewer of our own found this before release. Only PowerShell’s own words count now, and it’s one of the tests |

While updating these documents, we also found that a file waiting more than 30 minutes behind others was given up on. Brigalow now lets it wait.

![Tick Unblock to clear the download mark](images/windows-lab-clear-download-mark.png)

*Figure 1. Tick Unblock to clear the download mark*

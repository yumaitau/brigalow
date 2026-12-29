# Security 6 - Running untrusted scripts safely

The riskiest thing Brigalow does is run a script it knows nothing about.

![How a script is checked](images/scan.png)

*Figure 1. How a script is checked*

| Layer | What it does |
|----|----|
| **Checked first** | Malware scanning and code rules finish before the script runs. If either finds something serious, it’s never run |
| **One container each** | A new one for every upload, deleted afterwards. If deleting fails, it still stops by itself |
| **No way out** | The network blocks all outbound traffic. Azure’s own DNS and metadata services need separate rules, which the template adds. We tested this with a probe script on Azure |
| **Nothing to steal** | No Azure identity, no passwords, and no other scripts inside |
| **No rights** | It runs as an ordinary user, can’t gain more rights, and has limits on memory, files and processes |
| **Watched from outside its reach** | The recorder runs as a different user. The script can’t read its evidence or stop it |
| **45 seconds** | Then it’s stopped, and a person reviews it |

The usual sandbox runs Linux, so a script that only does harm on Windows can look quiet there. That’s why a quiet run never leads to a signature by itself.

**A second sandbox can try scripts on Windows.** It’s off until you turn it on. It’s sealed in the same way: a new container each time, no network, no Azure identity, and an ordinary user who can’t reach the program that’s watching. It clears a command only if the code rules already say that command does no more than read, and it really ran. It sees less than the Linux one, because Windows doesn’t let a container trace everything. A script can also tell that it’s being watched, so a quiet run there doesn’t clear anything else either.

**A script signed without a person has been checked, not read.** The check reads only a plain part of PowerShell and sends everything else to a reviewer. On 25 and 26 December 2026 we made five separate attempts to get past it. The first two found about 25 ways, and we rebuilt the check because of them. In the rebuilt one, the third found three more and the fourth found one. The fifth found two less serious kinds: codes that give orders to the window, and settings that outlive the script. It found no way to run other code, change a file or reach another computer. On 29 December we tried again, and found four more ways to get a script signed that should have gone to a person. One was a name with a letter that only looks like an ordinary one. All of them are fixed, and the tricks are now tests that run on every change. All the attempts were our own, with AI tools, and someone determined on the inside may still find another. An independent security test should include this.

**When the rules improve, old signatures are checked too.** Each day, Brigalow looks again at the signed files it still keeps. A script it signed by itself that would now go to a person is given to one. Anything harmful can’t be downloaded any more.

**We recommend having a person read every script at first,** until someone outside your team has tested Brigalow. It’s one setting, `--without-review nothing`, and the setup steps include it. The *Administrator Guide* explains the choice.

**Office files, programs and installers are never run or opened.** The sandbox only scans them for malware. Brigalow’s own server reads them, and a person decides unless the checks block the file. That means the server handles hostile files, so the code that reads them is kept small, has fixed limits and is tested with damaged files in every build.

## 6.1 What the rules treat as dangerous

These block the script, and nobody can override them. The rules look for the common forms of each one. Other ways of doing the same thing go to a reviewer.

- a match with known malware, or a file on a threat list
- a domain, address or link on a threat list, unless you choose to send those to a reviewer
- code that PowerShell can’t read
- downloading code and running it, or decoding hidden text and running it
- starting PowerShell with an encoded command
- changing Microsoft Defender settings, or trying to turn off script scanning
- tools often misused to load malware, such as `certutil`, `mshta` and `regsvr32`
- injecting code into memory, or loading a program straight from memory
- names of password-stealing tools
- clearing or removing event logs

These block an Office macro:

- a match with known malware or a threat list, as for scripts
- starting PowerShell with a hidden command
- downloading something, saving it and starting a program
- tools often misused to load malware
- changing Office’s own macro security settings
- using Windows functions that put code into memory
- names of password-stealing tools

These block an installer:

- a match with known malware or a threat list, as for scripts
- a command that starts PowerShell with hidden text
- a command that downloads code and runs it
- tools often misused to load malware, such as `mshta` and `certutil`
- changing Microsoft Defender settings
- making Windows start a different program in place of another
- names of password-stealing tools

A program or library is blocked only by known malware or a threat list. Anything else Brigalow notices goes to the reviewer, because text inside a program may only be a message.

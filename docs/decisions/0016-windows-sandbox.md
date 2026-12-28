# 0016: Trying scripts on Windows

Status: accepted. Built, and off until someone turns it on. Date: 28 December 2026.

## Why

The first sandbox runs Linux. It doesn't have Windows commands such as `Get-Service`, so it can't try them. Scripts that only read Windows details went to a person every time, and reviewers never saw what a riskier script does on Windows.

## Decision

A second sandbox tries some scripts on Windows, after the Linux one has finished.

1. **It gets scripts the Linux sandbox couldn't fully try, and ones a person has to read because of what's in them,** up to 5 MB. Malware scanning and the code rules come first, and a script they block is never sent.
2. **The code rules still decide what can be signed without a person.** A run on Windows clears a command only if the rules already say it does no more than read, and it really ran with no error. It never clears anything the rules found, or a command they don't know.
3. **Anything unexpected makes the result stricter.** If the script starts a program, writes or deletes a file, or tries to connect to another computer, a person decides. The same goes for one that doesn't finish.
4. **If the Windows sandbox fails, nothing changes.** The commands count as untried, and a person decides, as before.
5. **One new container each,** deleted afterwards. It has no way out to a network, no Azure identity, and no other files. Azure runs each one in its own small virtual machine.
6. **The script runs as an ordinary user.** It can't read or stop the program that watches it, and can't read or clear the logs.
7. **It's off by default.** On Azure, `--windows-sandbox` turns it on.

## What turning it on changes

With `plain`, a script that only reads Windows details can now be signed with no person reading it, once it's been tried. Without the Windows sandbox, only `reports` allows that. [Decision 0010](0010-without-review.md) says what that means: such a script can read more about your computers, and can only print it.

With `nothing`, a person still reads every script. They also see what it ran on Windows.

## What reviewers see

**What it ran on Windows** lists every PowerShell command, with what it was really given and any error. If a script hides a command's name in pieces, this shows the real one. A script can also print lines that look like commands, so the page tells reviewers to read the code too.

## What it can't do

- **It doesn't see everything.** Windows doesn't let a container trace its own kernel, as the Linux sandbox does. This uses PowerShell's own log, and watches programs, files and connections. It can miss something that's over in an instant, a message sent without connecting (UDP), and changes to files that Windows itself keeps changing. It doesn't report changes to the registry or to services, except as the commands that made them.
- **It goes by a command's name.** If a script uses `Get-Service` twice and only one of them runs, that counts for both. The code rules have checked each one.
- **It shows what an ordinary user can do.** A script that needs an administrator is refused, and the page shows the error.
- **It's a small Windows,** with fewer services than a real computer. There's no print spooler, for example. A command that asks for something missing fails, so it doesn't count as tried.
- **There's no domain,** so Active Directory commands can't be tried. They still need a person.
- **It usually takes four to seven minutes a script,** nearly all of it fetching the image. One of ours took 14, because Azure was slow to give us a container. Three run at once and three more can wait. The rest go to a person without it.
- **It's Windows PowerShell 5.1 on Windows Server 2022.** Azure had no room for Windows Server 2025 containers on a private network when we tried.
- **Programs, installers and macros aren't run.**

## What a reviewer found

Before this was released, a fresh reviewer tried to get past it. They found six things, all fixed. [The test in Azure](../proof/windows-sandbox/README.md) shows the result. The worst: PowerShell also writes down what a script prints, so a script could print something that looked like PowerShell saying it had run a command. Now only the start of each entry counts, which a script can't write. That's one of the tests.

## Alternatives

- **A Windows server that stays on.** It starts faster. But it costs money all the time, someone has to patch it, and one script could leave something behind for the next.
- **Running scripts as an administrator.** Reviewers would see more. But the script could then stop or fool the program watching it.
- **Letting a clean run on Windows clear anything.** A script can tell when it's being watched, and behave.

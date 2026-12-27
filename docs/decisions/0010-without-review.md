# 0010: Choosing what's signed without a person

Status: accepted. Date: 26 December 2026.

## The problem

Brigalow signs a script by itself when it only reads, calculates or prints. That doesn't suit everyone:

- **Some want a person to read every script.** The check is careful, but people have found ways past it before, and could again.
- **Some want fewer reviews.** The sandbox runs Linux, so it doesn't have commands such as `Get-Service` and `Get-ADUser`. Every script that uses one goes to a person. Reviewers who see harmless reports all day get used to waving them through, and that's a risk too.

## Decision

Each project has one setting, `without_review`. On Azure it's `--without-review`.

| Setting | Signed without a person | For |
|---|---|---|
| `nothing` | Nothing | Teams that want two people behind every signature |
| `plain` | Scripts that only read, calculate or print, using commands the sandbox can try | Most teams. This is what you get if you don't choose |
| `reports` | Those, and scripts that only read Windows details with 40 commands we've listed | Teams whose reviewers mostly see harmless reports |

**We recommend `nothing` for a new organisation,** until someone outside it has tested Brigalow's security. Since 28 December 2026, the setup steps include `--without-review nothing`, so a new site starts that way. The default for a site that never set it is still `plain`, so existing sites don't change.

Whatever you choose, Office files, programs and installers need a person, and dangerous files are blocked.

On Azure, the choice is remembered. Running the deployment again without the option can't start signing scripts that people were meant to read.

## What `reports` allows

1. **A fixed list of 40 commands.** Each one only reads. We took the list from Microsoft's reference pages, and every change is checked against a real Windows Server. Nothing gets on it because its name starts with `Get-`.
2. **Only on this computer, or in its own domain.** `-ComputerName`, `-Server`, `-CimSession` and `-Credential` need a person. So does anything that writes a file, a shortened option, or a command that's given something from the pipeline.
3. **Nothing that shows passwords.** Active Directory commands can only ask for, or search by, ordinary fields such as a name, department or last sign-in. `-Properties *` needs a person, because it can show a computer's stored password.
4. **Loading Microsoft's own module by name is fine,** such as `Import-Module ActiveDirectory`. Any other module needs a person. So does `#Requires -Modules`, because then the sandbox can't run any of the script.
5. **Everything else in the script is still checked.** `Get-Service | Stop-Service` needs a person.
6. **It says so.** The file's page names the commands the sandbox couldn't try.

## What each one costs

- **`nothing`** means a wait for every script, and more work for reviewers. Its page tells the uploader why a harmless script is waiting.
- **`reports`** means those commands are checked only by the code review rules, not by the sandbox as well. A signed report can also read more about your computers and people than before. It can only print it, because sending or saving it needs a person.

## Alternatives

- **A Windows sandbox.** It would try these commands for real, but it's slower, costs more and is harder to seal off. It's still on the [roadmap](../../ROADMAP.md).
- **`reports` for everyone.** We've told people these scripts always get a reviewer. Changing that should be their choice.
- **Any command starting with `Get-`.** Some of those reach other computers, save files or show passwords.

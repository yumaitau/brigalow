# Trying scripts on Windows

Brigalow can try scripts in a second sandbox, on Windows. [Decision 0016](../../decisions/0016-windows-sandbox.md) explains why, and what it can't see.

We tested it in Azure Australia East on 28 December 2026. Six scripts went through both sandboxes, with Brigalow's own code asking Azure for the containers and applying the real rules, set to `plain`. The next section covers real uploads.

| Script | Without Windows | With it | Why |
|---|---|---|---|
| Lists services that are stopped | Needs a person | **Signed** | It only read, and every command ran |
| Lists updates, local groups and who owns a folder | Needs a person | **Signed** | The same |
| Looks up staff in Active Directory | Needs a person | Needs a person | There's no directory in the sandbox, so that was never tried |
| Restarts the print spooler | Needs a person | Needs a person | The rules don't allow that without a person, whatever happened |
| Hides `Stop-Service` in pieces, then leaves a file behind | Needs a person | Needs a person | The reviewer sees `Stop-Service -Name EventLog`, and the file it wrote |
| Prints something that looks like PowerShell saying it ran a command | Needs a person | Needs a person | A made-up line doesn't count as running it |

[Everything each one ran, and what was found](results.json)

## With real uploads

The same day, we turned it on for our test site and uploaded two scripts through the website, as anyone would.

**One lists stopped services.** It was signed after five and a half minutes, with no person reading it. Before, it would have waited for one.

![What the first script ran on Windows](stopped.png)

**The other restarts the time service,** with the service's name split in two. After seven minutes it went to a reviewer, who can see the whole name, and that Windows refused an ordinary user.

![What the second script ran on Windows](restart.png)

Both pages said that the script was being tried on Windows while it was there.

## How long it took

Each check on Windows took between four and seven minutes. Nearly all of that is Azure fetching the image. In an earlier run, one took 14. The usual sandbox took one to one and a half minutes for the same scripts.

## Is it sealed?

From inside a container on the same closed network, we tried to open a website and Azure's own metadata service. Neither answered. A script also tried to read the sandbox's files, change itself, and stop the program watching it, and was refused each time.

## What went wrong on the way

- **Windows' own event log lost everything an ordinary user's script said.** The sandbox now records PowerShell's messages itself.
- **Setting up a new account looked like the script writing files.** That now happens before the watching starts.
- **A reviewer of our own found six problems before release,** including the made-up line above. All are fixed, and most are now tests.
- **Azure had no room for Windows Server 2025 containers** on a private network, so this uses Windows Server 2022.

The tests in `deploy/sandbox-windows/test.ps1` run 14 scripts on real Windows each time the image is built, and on every change to Brigalow. We deleted everything we made in Azure for this.

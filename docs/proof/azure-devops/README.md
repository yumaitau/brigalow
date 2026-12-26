# A real Azure DevOps pipeline signing a whole repository: evidence

On 26 December 2026, a pipeline in a real Azure DevOps organisation sent a repository's scripts to our test site in Azure Australia East. The design is in [decision 0015](../../decisions/0015-build-pipelines.md).

Nobody gave Azure DevOps a password or a token for Brigalow. Each build proved which pipeline and branch it was, and Brigalow trusted one pipeline, on `main` only.

| Build | What we did | What happened |
|---|---|---|
| 3 | Ran it from another branch | **Refused.** Its log listed the details an administrator needs to trust it |
| 5 | Ran it on `main`, with six files nobody had sent before | Two were signed straight away. Four needed a reviewer, so the build failed and published nothing |
| 6 | Ran it again, once the four were approved | **Passed.** It sent nothing, and published all six signed copies. The signing step took 15 seconds |
| 7 | Changed one harmless script | The build started by itself and sent only that script. **Passed** |
| 8 | Added a script that downloads code and runs it | **Failed,** with an error on the line that does it |

Builds 1, 2 and 4 say nothing about Brigalow. The first two ran before our site had this feature. In the other, Git didn't answer on the busy Mac that ran it.

## Collecting an approval by itself

The pipeline in Brigalow's Help also has a schedule, so nobody has to start it again after an approval. We tested that with builds every five minutes instead of every half hour:

| Time | What started the build | What happened |
|---|---|---|
| 12:55 pm | We changed a script that a reviewer has to read | Failed. The script was sent, and was waiting |
| 1:00 pm | The schedule | Failed. The script was still waiting, and wasn't sent again |
| 1:01 pm | | The script was approved |
| 1:05 pm | The schedule | **Passed.** All six signed copies were published |
| 1:10 and 1:15 pm | Nothing | A build had passed, so the schedule stopped |

## What the reviewer saw

![The folder in Brigalow: four files need a review and two are signed](waiting.png)

## What the build said

These are lines from build 5's log. Azure DevOps shows the warnings on the build's own page, with each file and line:

```text
Sending 6 files as "brialow, build 20261226.5". Watch it at https://brigalow.example/…

        4  Needs review
        2  Signed

4 need a reviewer. Run this again when they've decided.
##[warning]modules/Disk/Disk.psd1(5,1): warning : Importing this module also loads Disk.format.ps1xml (FormatsToProcess)
##[warning]services/Restart-PrintSpooler.ps1(3,1): warning : Runs Restart-Service, which isn't on the list of commands known to be harmless
```

And from build 8:

```text
##[error]scripts/Install-Tool.ps1(3,1): error : Downloads code and runs it, so nobody can check what will really run
```

## The refusal, in the audit log

![The audit log says Brigalow doesn't trust the branch, and gives Azure DevOps's ID for the run](refused.png)

Azure DevOps numbers every run in a project as well as each pipeline's builds. Run 5 is build 3 above.

## The signed files

We downloaded what builds 6 and 7 published, and checked all 12 files with `osslsigncode`, an independent tool. Every signature and timestamp was valid. The five files that hadn't changed start with exactly what's in the repository. When we changed a few letters in one, it was refused.

[One of them](Restart-PrintSpooler.ps1) is here, with [the pipeline](azure-pipelines.yml).

## What we fixed along the way

- Apostrophes in Brigalow's reasons arrived as question marks. Our check that stops file names giving a build orders was too strict.
- When nothing had changed, the build said it saved "0 new signed copies", although all six were there. It now says how many are signed.

## Good to know

- The agent was on a Mac, on the only network the test site accepts.
- The approvals were made with a real reviewer's account, by the assistant that ran this test. The scripts were harmless ones we wrote for it.
- The grey boxes in the pictures cover our organisation's name.

## Not tested

- Agents on Windows or Linux with a real organisation. The script's own tests also run in Windows PowerShell 5.1.
- Code kept on GitHub and built by Azure DevOps.
- Azure DevOps Server.

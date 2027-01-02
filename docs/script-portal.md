# Script portal

New here? Start with the [step-by-step guides](../README.md#guides).

People upload a PowerShell script in the browser. Brigalow scans it for malware, checks the code and runs it in a sealed sandbox. Harmless scripts are signed straight away. Risky ones wait for a person, and dangerous ones are blocked. The portal is off unless you configure it.

It can also sign [Office macros](#office-files-with-macros) and [programs and installers](#programs-and-installers). Each is a separate option, and a person approves every one.

## What happens to a script

1. **Upload.** `.ps1`, `.psm1`, `.psd1` or `.ps1xml`, up to 20 MB each and 100 MB together, 20 at a time. Add a ticket number if you use them.
2. **Malware scan** with ClamAV.
3. **Code review rules**, using PowerShell's own parser.
4. **Sandbox run.** The script runs as an unprivileged user in a new container with no network. Brigalow records the programs it starts, files it writes or deletes and connections it attempts.
5. **Decision.**

| Result | What happens |
| --- | --- |
| Clean or low | Signed automatically |
| Medium | Waits for an approver who isn't the author. They must give a reason to reject it |
| High, or malware found | Blocked. Nobody can override it |
| Any check fails or times out | Not signed |

6. **Download** the signed copy. Your original file is unchanged.

Automatic signing is deliberately narrow: only scripts made of commands known to read, calculate or print. Deleting a file, calling .NET directly or starting a program always needs a reviewer. The sandbox is Linux, so Windows-only commands can't be observed there and are sent for review too.

You can change that for each project with `without_review` (`--without-review` on Azure). `nothing` has a person read every script. `reports` also signs everyday Windows reports that use commands such as `Get-Service` and `Get-ADUser`. [What each one allows, and what it costs](decisions/0010-without-review.md)

**We recommend `nothing` at first,** until someone outside your team has tested Brigalow's security. A new site starts with `plain`, so you have to choose it.

## Office files with macros

Set `macros = true` for a project (`--macros` on Azure) to accept `.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`, `.ppam` and `.ppsm` files too. They go through the same page, malware scan, threat lists, approvals and audit log, with these differences:

- **Every one needs a reviewer.** Brigalow reads the code and points out risks, but can't run it.
- **The page starts with what the code can do,** in plain words, for people who can't read VBA. Fixed rules make the list and it decides nothing. The API gives the same lines in `macros`. [How it works](decisions/0006-office-macros.md#what-the-code-can-do-in-plain-words).
- **The signed copy is rebuilt from the code the reviewer read.** The compiled copy and any older signature are left out.
- **Some files can't be signed:** older formats such as `.xls`, files with a password, Excel 4.0 macro sheets, and documents already signed as a whole. The page says what to do about each.

It uses Office's newest macro signature, V3. Office needs an update from about March 2021 or later to accept it. [How it works](decisions/0006-office-macros.md), and [what happened in Office 2024](proof/office-macros/README.md).

Update the sandbox image before you turn this on. An older one refuses Office files, so they'd all end as "Couldn't finish".

## Programs and installers

Set `programs = true` for a project (`--programs` on Azure) to accept `.exe`, `.dll`, `.ocx` and `.msi` files too, up to 50 MB each. They go through the same page, malware scan, threat lists, approvals and audit log, with these differences:

- **Every one needs a reviewer,** because nobody can read a finished program and Brigalow can't run one. Reviewers can download a copy to try on a spare computer. Its name ends in `.unsigned`, so it can't start by accident.
- **The uploader has to say where it came from.** Reviewers check that first.
- **For an installer, the reviewer sees what it would do:** every command and script it runs, the services and files it installs, and the Windows settings it changes.
- **Some files can't be signed:** ones that already have a signature, drivers, archives such as `.zip`, and packages such as `.msix`. The page says what to do about each.

Signing an installer doesn't sign the files inside it. Get the program signed, build the installer with the signed copy, then get the installer signed.

Before you turn this on, update the sandbox image, as for Office files, and [apply the database changes](operations.md#upgrade). Brigalow checks up to three files at a time, but a program is checked on its own, so other uploads may wait a little longer.

For a file bigger than 50 MB, a build system can send a fingerprint and sign through the [PKCS#11 module](integrations/pkcs11.md). That skips the portal's checks. [How it all works](decisions/0007-programs.md)

## Before you share a signed file

Windows marks anything you download, and the mark goes with the file to a shared folder. Until it's cleared, Windows 11 may stop a program with **Windows protected your PC**, even if it's signed. It doesn't if someone already chose **Keep anyway** in Edge. Windows Server asks before it runs, and Office opens files in Protected View. A form that shows when a workbook opens can also give an error.

Right-click your signed copy, choose **Properties**, tick **Unblock** and choose **OK**. In PowerShell, use `Unblock-File`. Signed scripts run with the mark on.

Don't save a signed script from an editor. Notepad, Visual Studio Code and Git can change its line endings, which breaks the signature. Brigalow points out a script this could happen to, on its page and after you upload several. [What breaks one, and how to avoid it](proof/downloads-and-changes/README.md)

If the file is on a file server, Windows also has to treat that server as part of your own network. Otherwise it warns about every program there and doesn't show who signed it. Use the Group Policy setting **Intranet Sites: Include all network paths (UNCs)**.

## Make Windows require signed scripts

Install your root certificate in *Trusted Root Certification Authorities* and the signing certificate in *Trusted Publishers*, using Group Policy or Intune. Then set the execution policy to `AllSigned`:

```powershell
Set-ExecutionPolicy AllSigned -Scope LocalMachine
```

Test on a few machines first: this blocks every unsigned script.

Microsoft describes execution policy as a safeguard against mistakes, not a security boundary. This is what got an unsigned script past `AllSigned` in our tests:

| | Set on the computer itself, as above | Set by Group Policy |
| --- | --- | --- |
| Adding `-ExecutionPolicy Bypass` | Runs, full freedom | Refused |
| Piping the text into PowerShell | Not tested. Expect the same | Runs, full freedom |

So set it by Group Policy, and add App Control for Business. With App Control on, a script that got past `AllSigned` ran restricted. See the [Windows test](proof/windows-lab/README.md#scripts) and [how we made the policy](proof/app-control/README.md).

Signatures without a timestamp stop being valid when the signing certificate expires. Configure a timestamp service, or re-sign before then. With Azure Artifact Signing, certificates last 72 hours, so set `timestamp` to `required` in both policies.

### PowerShell 7 needs its own setting

PowerShell 7 ignores the Windows PowerShell policy, and runs unsigned scripts until you set its own. PowerShell 7.7.1 also refuses signed scripts for ordinary users, so use 7.6. [What we saw, and what to set](proof/windows-11/README.md)

### Programs and installers need App Control

Windows doesn't check a program's signature by itself, and `AllSigned` covers only PowerShell. Without App Control, unsigned programs run, and so does a signed program that's been altered. With it on, both are blocked, and unsigned or altered installers fail with error 1625. [What we saw](proof/windows-lab/README.md#programs)

We loaded the policy on each computer ourselves. We got the same results on [Windows 11](proof/windows-11/README.md). We haven't tested sending it by Group Policy or Intune. Run yours in audit mode first.

### Artifact Signing and AllSigned

`AllSigned` runs a script without asking only if its exact publisher certificate is in *Trusted Publishers*. Azure Artifact Signing replaces that certificate about once a day, so a computer that trusts today's certificate won't run a script signed tomorrow. We [tested this on Windows](proof/azure-artifact-signing/README.md#what-windows-did).

| You enforce signing with | Use |
| --- | --- |
| Execution policy (`AllSigned`) | Your own HSM key and certificate, which stay the same |
| App Control for Business only | Either. Its rules can name the profile's permanent identity (EKU), which survives renewal ([tested](proof/app-control/README.md)) |
| Both, which we recommend | Your own HSM key and certificate |

## Set it up

1. Register a key with purpose `intake`, import its certificate chain and activate it.
2. Create two policies on that key, both with purpose `intake`: one without approval, one with an approval rule. Use `role:approver` as the approver to let everyone with the Approver role decide, so you can manage reviewers on the Users page.
3. Add the portal to the server configuration, using the policy names:

```toml
[intake]
checks_at_once = 3                 # from 1 to 20. Three is the usual number
gb_a_day = 5                       # what one person or build can send in 24 hours, from 1 to 1000

[intake.scanner]
kind = "http"                      # a sandbox container you isolate yourself
url = "http://sandbox.internal:8088/"
# windows_url = "http://windows-sandbox.internal:8088/"   # optional, to try scripts on Windows too
token_file = "/run/brigalow/sandbox-token"

[[intake.bindings]]
org = "<organisation UUID>"
project = "<project UUID>"
auto_policy = "scripts-auto"
review_policy = "scripts-review"
macros = false                     # true also accepts Office files with macros
programs = false                   # true also accepts .exe, .dll, .ocx and .msi files
without_review = "plain"           # "nothing" has a person read every script; "reports" also signs everyday Windows reports
# macro_policy = "macros-review"     # optional: another review policy for Office files
# program_policy = "programs-review" # optional: another one for programs and installers
```

`macro_policy` and `program_policy` (`--macro-policy` and `--program-policy` on Azure) let one kind of file need more people, or other people, than the rest. Each names a policy with purpose `intake` and an approval rule. Without them, these files use `review_policy`.

- **Brigalow won't start** if one is empty or the same as `auto_policy`. If it's there but `macros` or `programs` is off, the log has a warning.
- **The Policies page says so** if there's no such policy, it has no approvers or it's for another purpose. Files of that kind aren't taken until it's fixed. Others are signed as usual.
- **The setting works the same way in Docker and Kubernetes,** because both read this file. Restart the server after you change it.
- **Files that were waiting already keep their rule.**
- **A version before 1.121 doesn't start with either of them.** Take them out before you go back. New files of that kind then need only what `review_policy` asks for.

**For several teams,** add another `[[intake.bindings]]` for each project that people upload to. Each needs a key and two policies of its own. Who sees which project's files is a matter of roles ([how to keep teams apart](documents/source/admin-guide/01-access.md#keep-teams-apart)). On Azure, `deploy.py --projects` writes them from [a file](documents/source/azure/01-guide.md#let-more-teams-upload).

On Azure, use `kind = "azure_container_instances"`, which creates and deletes one container per upload. See [the Azure deployment](../deploy/azure/README.md).

`checks_at_once` is how many files Brigalow checks at the same time. Files from folders use at most two thirds of the places, so a folder never holds up someone with one file. However many places there are, no more than 60 MB of files is being checked at once, and a program has the server to itself. If you raise it with `kind = "http"`, make sure your sandbox can keep up.

`gb_a_day` is how much one person or build can send in 24 hours. Without a limit, a build that sent the same installer every few minutes would fill the database in days, and then nobody could get anything signed. On Azure, it's `--gb-a-day`. An upload over the limit gets status 422 with `"code": "daily_limit"`, so a program can tell it from a file that can't be signed.

**If nothing of that kind can be signed in the project yet,** because its key or policies aren't there, an upload gets status 422 with `"code": "not_set_up"`, and nothing is kept. `error` says who has to do what. Before 1.122, such a file was taken and ended with `intake_policy_invalid`. There's no setting for this.

On Azure, `deploy.py` sets `checks_at_once` to 6. **Azure allows about 300 new containers an hour**, and each check needs one, so 6 is enough to reach that. To go faster, ask Microsoft to raise *container group creates per hour*, then add `--checks-at-once` with a higher number. When Azure says there are too many, files wait for up to an hour and then carry on.

Build the sandbox from `deploy/sandbox` and rebuild it daily: malware signatures are baked in because the sandbox has no network. Never give it a route out, a cloud identity or access to other systems. With `kind = "http"`, isolation is your responsibility.

**To try scripts on Windows as well,** build `deploy/sandbox-windows` and give its address as `windows_url`. On Azure, `--windows-sandbox` does this for you, and SOP 23 has the steps. It's a separate container, with the same token and the same isolation. [Decision 0016](decisions/0016-windows-sandbox.md) says what it changes, and what it can't see.

An `intake` key signs only files that went through these checks. Requests to sign a digest directly with it are refused.

## Use it from a pipeline

```sh
curl --fail --data-binary @Get-Report.ps1 -H "Authorization: Bearer $BRIGALOW_TOKEN" \
  "https://brigalow.example/v1/orgs/$ORG/projects/$PROJECT/scripts?name=Get-Report.ps1&reference=CHG0031337"   # returns an id
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" "https://brigalow.example/v1/orgs/$ORG/scripts/$ID"
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" "https://brigalow.example/v1/orgs/$ORG/scripts/$ID/signed" -o Get-Report.ps1
```

That uses an API token. Pipelines on GitHub, GitLab and Azure DevOps can [sign in without one](guides/pipelines.md).

The answer to an upload also has a list of `warnings`, usually empty. `unix-line-endings` means that saving the signed copy in an editor could break its signature. If your pipeline gets its scripts from Git on Linux, add `*.ps1 text=auto eol=crlf` to `.gitattributes` in the repository with your originals, and the same for `*.psm1` and `*.psd1`. Don't leave out `=auto`, because plain `text` damages UTF-16 scripts.

That answer, and the one about a file's status, also has `build`: what the build system vouches for, if the pipeline used its own identity. It has `system`, `repository`, `ref`, `ref_type`, `ref_protected`, `commit`, `environment`, `workflow`, `workflow_file`, `pipeline`, `run` and `commit_url`, and each one is `null` if it isn't known. `build` itself is `null` for a person and for an API token. Nothing that a sender types can get in there.

For a program or installer, add where it came from: `&origin=https://builds.example/482`, with any spaces and symbols URL-encoded.

422 means the file wasn't accepted, and the answer says why. 429 means *not yet*: that token already has 50 files waiting, or has sent too many requests in a minute. Send it again later.

### Send a whole folder

On Windows, [use the script](guides/send-a-folder.md). Anything else can use the same addresses, with a token or a pipeline's own identity:

| Request | What it does |
| --- | --- |
| `POST /v1/orgs/$ORG/projects/$PROJECT/folders` with `{"name":"Finance scripts","files":120,"reference":"CHG0031337"}` | Starts a folder for up to 1,000 files, and gives back its `id` |
| `POST /v1/orgs/$ORG/folders/$ID/files?path=Month%20end/Get-Total.ps1` with the file as the body, up to 20 MB | Sends one file. `result` is `sent`, `same` if nothing changed, `left_out` if Brigalow can't sign it, `kept` if the last version is still being reviewed, or `full` |
| The same with `&skipped=big`, `unreadable` or `not_sent`, and no body | Lists a file without sending it |
| `POST /v1/orgs/$ORG/folders/$ID` with `{}` | Says that was the last one |
| `POST /v1/orgs/$ORG/folders/$ID` with `{"files":120}` | Starts sending again, for files that are new, changed or didn't finish |
| `GET /v1/orgs/$ORG/folders/$ID` | Every file's `status`, and its `id` for downloading the signed copy. Once everything has a result, `needs` says why a signed file can't be rolled out yet: it loads one from the folder that isn't signed. Otherwise it's `null`. `needs_unknown` is `true` if it starts something whose name isn't written in it, so nobody can tell |

Only the token that started a folder can add to it. Reviewers see it on the **Folders** page like any other.

## Limits

- A clean result means nothing bad was seen, not that a file is safe. A signature means the checks or a named person accepted that exact file.
- Uploads are stored in the database so reviewers and auditors can see what was signed. They're kept for good unless an administrator chooses a period on the **Retention** page ([how it works](decisions/0008-retention.md)). Don't upload anything containing passwords. The checks catch only one common way of writing them in a script.
- Brigalow can't run Office macros to see what they do, so a person reads every one. A signature covers only the macros and forms, not the rest of the document. [Office 2024 accepts signed files](proof/office-macros/README.md). So does [Excel in Microsoft 365 Apps](proof/microsoft-365-apps/README.md), but we haven't finished testing Word and PowerPoint there, or tested older or 32-bit versions.
- Brigalow doesn't look at the files inside an installer, apart from the malware scan.
- Very long scripts are shown 5,000 lines at a time. Reviewers can download the original to read it in an editor.
- Scripts with non-English characters must be saved as UTF-8 with BOM.

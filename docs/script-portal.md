# PowerShell script portal

New here? Start with the [step-by-step guides](../README.md#guides).

People upload a script in the browser. Brigalow scans it for malware, reviews the code, runs it in a sealed sandbox and signs it if it's safe. It is off unless you configure it.

## What happens to a script

1. **Upload.** `.ps1`, `.psm1` or `.psd1`, up to 20 MB each and 100 MB together, 20 at a time. Add a ticket number if you use them.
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

## Office files with macros

Set `macros = true` for a project to accept `.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm` and `.ppam` files too. They go through the same page, malware scan, threat lists, approvals and audit log, with these differences:

- **Every one needs a reviewer.** Brigalow reads the code and points out risks, but can't run it.
- **The signed copy is rebuilt from the code the reviewer read.** The compiled copy and any older signature are left out.
- **Some files can't be signed:** older formats such as `.xls`, files with a password, Excel 4.0 macro sheets, and documents already signed as a whole. The page says what to do about each.

It uses Office's newest macro signature, V3. Office needs an update from about March 2021 or later to accept it. [How it works, and what isn't proven yet](decisions/0006-office-macros.md).

Update the sandbox image before you turn this on. An older one refuses Office files, so they'd all end as "Couldn't finish".

## Programs and installers

Set `programs = true` for a project to accept `.exe`, `.dll` and `.msi` files too, up to 50 MB each. They go through the same page, malware scan, threat lists, approvals and audit log, with these differences:

- **Every one needs a reviewer,** because nobody can read a finished program and Brigalow can't run one.
- **The uploader has to say where it came from.** Reviewers check that first.
- **For an installer, the reviewer sees what it would do:** every command and script it runs, the services and files it installs, and the Windows settings it changes.
- **Some files can't be signed:** ones that already have a signature, drivers, archives such as `.zip`, and packages such as `.msix`. The page says what to do about each.

Sign a program before you put it in an installer, then sign the installer. [How it works](decisions/0007-programs.md). Update the sandbox image first, as for Office files.

## Make Windows require signed scripts

Install your root certificate in *Trusted Root Certification Authorities* and the signing certificate in *Trusted Publishers*, using Group Policy or Intune. Then set the execution policy to `AllSigned`:

```powershell
Set-ExecutionPolicy AllSigned -Scope LocalMachine
```

Test on a few machines first: this blocks every unsigned script. Microsoft describes execution policy as a safeguard against mistakes, not a security boundary, so use App Control for Business as well where you need enforcement. In [our test](proof/app-control/README.md), `-ExecutionPolicy Bypass` got an unsigned script past `AllSigned` with full freedom; with App Control on, the same script ran restricted, and unsigned programs didn't run at all.

Signatures without a timestamp stop being valid when the signing certificate expires. Configure a timestamp service, or re-sign before then. With Azure Artifact Signing, certificates last 72 hours, so set `timestamp` to `required` in both policies.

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
[intake.scanner]
kind = "http"                      # a sandbox container you isolate yourself
url = "http://sandbox.internal:8088/"
token_file = "/run/brigalow/sandbox-token"

[[intake.bindings]]
org = "<organisation UUID>"
project = "<project UUID>"
auto_policy = "scripts-auto"
review_policy = "scripts-review"
macros = false                     # true also accepts Office files with macros
programs = false                   # true also accepts .exe, .dll and .msi files
```

On Azure, use `kind = "azure_container_instances"`, which creates and deletes one container per upload. See [the Azure deployment](../deploy/azure/README.md).

Build the sandbox from `deploy/sandbox` and rebuild it daily: malware signatures are baked in because the sandbox has no network. Never give it a route out, a cloud identity or access to other systems. With `kind = "http"`, isolation is your responsibility.

An `intake` key signs only scripts that went through these checks. Requests to sign a digest directly with it are refused.

## Use it from a pipeline

```sh
curl --fail --data-binary @Get-Report.ps1 -H "Authorization: Bearer $BRIGALOW_TOKEN" \
  "https://brigalow.example/v1/orgs/$ORG/projects/$PROJECT/scripts?name=Get-Report.ps1&reference=CHG0031337"   # returns an id
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" "https://brigalow.example/v1/orgs/$ORG/scripts/$ID"
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" "https://brigalow.example/v1/orgs/$ORG/scripts/$ID/signed" -o Get-Report.ps1
```

For a program or installer, add where it came from: `&origin=https://builds.example/482`, with any spaces and symbols URL-encoded.

## Limits

- A clean result means nothing bad was seen, not that a script is safe.
- Uploads are stored in the database so reviewers and auditors can see what was signed. There is no automatic deletion yet. Don't upload scripts containing passwords. The checks catch only one common way of writing them.
- Brigalow can't run Office macros to see what they do, so a person reads every one. A signature covers only the macros and forms, not the rest of the document. [Office 2024 accepts signed files](proof/office-macros/README.md). We haven't tested other versions.
- Very long scripts are shown 5,000 lines at a time. Reviewers can download the original to read it in an editor.
- Scripts with non-English characters must be saved as UTF-8 with BOM.

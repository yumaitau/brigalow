# Setting up Windows with Group Policy

On 24 December 2026 we built a small Windows domain in Azure and gave it the settings in the [Administrator Guide](../../documents/source/admin-guide/01-access.md), guides 9 and 10. Then we joined a new Windows 11 computer to it. Its certificates and script settings came from Group Policy, not by hand. The person using it, Kim, was an ordinary user. Both computers have since been deleted.

The script was signed by the Azure test site with its HSM key. It's [one you can check yourself](../azure-australia-east/README.md).

**It worked without touching the computer.** Windows 11 ran the signed script straight away, and refused the altered and unsigned ones. `results.json` has the results.

## What Kim saw

| What Group Policy had sent | Signed script | Altered script | Unsigned script |
| --- | --- | --- | --- |
| The certificate, and `AllSigned` | Ran | Refused, `HashMismatch` | Refused, `NotSigned` |
| `AllSigned`, without the certificate under *Trusted Publishers* | Windows asked first | Not tried | Not tried |
| The certificate under *Untrusted Certificates*, as in SOP 9 | Refused, `NotTrusted` | Not tried | Not tried |

First, Kim opened PowerShell in the folder with the script:

![Typing powershell in File Explorer's address bar](explorer-type-powershell.png)

![Windows says the signed script is valid, and runs it](check-and-run.png)

![Windows refuses the altered script and the unsigned one](check-broken.png)

Without the certificate under *Trusted Publishers*:

![Windows asks whether to run software from an untrusted publisher](publisher-question.png)

After the emergency step:

![Windows refuses the signed script, because its certificate isn't trusted any more](certificate-not-trusted.png)

## The settings

Three policies were linked to an organisational unit (OU) called *Pilot computers*. The Office ones are for people, not computers, so they were in a fourth policy, linked to an OU called *People*.

![Three policies linked to the pilot computers](gp-pilot-computers.png)

| Setting | Where it is in Group Policy | Picture |
| --- | --- | --- |
| Trust the signing certificate | Computer Configuration, Windows Settings, Security Settings, Public Key Policies | [Trusted Publishers](gp-trusted-publishers.png) |
| Stop trusting it | The same place | [Untrusted Certificates](gp-untrusted.png) |
| Only signed scripts | Computer Configuration, Administrative Templates, Windows Components, Windows PowerShell | [Turn on Script Execution](gp-script-execution.png) |
| The same for PowerShell 7 | Computer Configuration, Administrative Templates, PowerShell Core | [Turn on Script Execution](gp-powershell-7.png) |
| Treat file servers as your own network | Computer Configuration, Administrative Templates, Windows Components, Internet Explorer, Internet Control Panel, Security Page | [Intranet Sites](gp-intranet.png) |
| Stop Edge questioning scripts from Brigalow | Computer Configuration, Administrative Templates, Microsoft Edge | [Download warnings](gp-edge.png) |
| Only signed macros | User Configuration, Administrative Templates, Microsoft Excel 2016, Excel Options, Security, Trust Center | [All of Excel's](gp-excel-trust-center.png), [the main one](gp-macro-settings.png) |
| Only V3 signatures | User Configuration, Administrative Templates, Microsoft Office 2016, Security Settings, Trust Center | [V3 signatures](gp-v3.png) |

To see whether they've reached a computer, look at **MachinePolicy**, which is Group Policy. It wins over the computer's own setting, **LocalMachine**. That one was `Unrestricted` here, and unsigned scripts were still refused.

![Get-ExecutionPolicy shows that AllSigned came from Group Policy](policy-arrived.png)

![The signed script is valid, because the root certificate arrived](certificate-arrived.png)

## What App Control records in audit mode

We ran an unsigned program and an unsigned script on the server, with App Control watching but not blocking. The policy was [built this way](../app-control/README.md#how-the-policy-was-built).

![Event 3076, for the program](event-3076.png)

![Event 8028, for the script](event-8028.png)

## What we fixed in the guides

- **PowerShell 7's policy script fails in Windows PowerShell.** `InstallPSCorePolicyDefinitions.ps1` says "Unable to find type". Run it in PowerShell 7.
- **Edge's setting takes one line.** Our guide showed it on three.
- **`NotTrusted` wasn't explained.** Windows says this once a certificate is under *Untrusted Certificates*.

## What this doesn't show

- **The PowerShell 7, Edge, file server and Office settings working.** Here we only set them and took pictures. We tested what they do before: [PowerShell 7](../windows-11/README.md), [Edge](../downloads-and-changes/README.md), [file servers](../windows-lab/README.md) and [Office](../office-macros/README.md).
- **Adding certificates by hand.** A script put the settings into Group Policy, and we checked them in the editor.
- **App Control sent by Group Policy, or anything sent by Intune.**

Windows 11 Enterprise 25H2 (build 26200.10251), Windows Server 2025, PowerShell 7.6.11's policy templates, and Microsoft's templates for Edge 161 and Office (5568.1000). Apart from cropping, the pictures aren't edited.

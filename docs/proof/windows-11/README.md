# Windows 11 and PowerShell 7

On 24 December 2026 we tried files signed by the Azure test site on a Windows 11 Enterprise 25H2 computer (build 26200.10251), in Windows PowerShell 5.1 and two versions of PowerShell 7. The person using it was an ordinary user, not an administrator. The computer has since been deleted. `results.json` has every result.

**Signed files work on Windows 11, with the same limits as on [Windows Server](../windows-lab/README.md). PowerShell 7 needs settings of its own.**

## PowerShell 7 ignores the usual policy

The Group Policy setting most people use, **Turn on Script Execution** under *Windows PowerShell*, covers only Windows PowerShell. PowerShell 7 took no notice of it, and ran unsigned and altered scripts.

![PowerShell 7.6 runs the unsigned script, although Windows PowerShell is set to AllSigned](powershell-7-ignores-the-usual-policy.png)

PowerShell 7 has the same setting under *PowerShell Core*. Either set it to **Allow only signed scripts**, or choose **Use Windows PowerShell Policy setting**. Both worked in PowerShell 7.6.

| As an ordinary user | Windows PowerShell 5.1 | PowerShell 7.6.11 | PowerShell 7.7.1 |
| --- | --- | --- | --- |
| Policy set for Windows PowerShell only | Refuses unsigned | **Runs everything** | **Runs everything** |
| Policy set for PowerShell 7 too: signed | Runs | Runs | **Refused** |
| Policy set for PowerShell 7 too: unsigned, altered, or with `-ExecutionPolicy Bypass` | Refused | Refused | Refused |
| Unsigned text piped in | Runs, full freedom | Runs, full freedom | Runs, full freedom |
| Unsigned text piped in, with App Control on | Runs, but restricted | Runs, but restricted | Runs, but restricted |

![PowerShell 7.6 with its own policy: the signed script runs, the unsigned one doesn't](powershell-76.png)

**PowerShell 7 also needs to trust Microsoft's certificates.** Its own files are signed, but `AllSigned` still asks about their publisher. Until we added those certificates to Trusted Publishers, commands such as `Get-ExecutionPolicy` failed. [How we did it](#trust-powershell-7s-own-files)

## Don't use PowerShell 7.7.1 with AllSigned

It refused every script for an ordinary user, including signed ones, with "AuthorizationManager check failed". Administrators and the SYSTEM account could run signed scripts. The error underneath says a process has exited, which looks like [a fault others have reported](https://github.com/PowerShell/PowerShell/issues/28592). It has nothing to do with the signature. PowerShell 7.6, the long-term release, works.

![PowerShell 7.7.1 refuses the signed script too](powershell-77.png)

## Programs and installers

| | Without App Control | With App Control |
| --- | --- | --- |
| Signed program | Runs | Runs |
| Unsigned program, or a signed one altered by one bit | **Runs** | Blocked |
| Signed installer, as an administrator | Not tested | Installs |
| Unsigned installer, or a signed one altered by one byte | Not tested | Refused, error 1625 |

**Clearing the download mark matters more on Windows 11.** With the mark on, Windows Defender SmartScreen stopped our signed program. It judges programs by how many people use them and by public certificates, and a private one is neither. Without the mark, the same file ran straight away.

We had added that mark ourselves. Later we [downloaded the file in Edge](../downloads-and-changes/README.md#using-a-downloaded-file). Once someone chooses **Keep anyway** there, Windows doesn't stop the file again.

![Windows 11 stops a downloaded program that our own certificate signed](downloaded-program.png)

## Trust PowerShell 7's own files

Run this as an administrator in Windows PowerShell, on one computer. Then send the certificates out with Group Policy.

```powershell
$store = New-Object Security.Cryptography.X509Certificates.X509Store 'TrustedPublisher', 'LocalMachine'
$store.Open('ReadWrite')
Get-ChildItem 'C:\Program Files\PowerShell\7' -Recurse -Include *.ps1xml, *.psd1, *.psm1, *.ps1 |
    ForEach-Object { Get-AuthenticodeSignature $_.FullName } |
    Where-Object { $_.Status -eq 'Valid' -and $_.SignerCertificate.Subject -match 'O=Microsoft Corporation' } |
    ForEach-Object { $store.Add($_.SignerCertificate) }
$store.Close()
```

Microsoft changes these certificates from time to time, so do it again after updating PowerShell 7.

## What this doesn't show

- **Office.** We [tested Microsoft 365 Apps on Windows 11 separately](../microsoft-365-apps/README.md).
- **Settings sent by Intune.** Here we wrote the same registry values that Group Policy writes, and loaded the App Control policy ourselves. Later, we [sent the script settings by Group Policy](../group-policy/README.md), and Windows PowerShell gave the same results. The App Control policy was Microsoft's `AllowMicrosoft` example plus our certificate.
- **Other editions and versions** of Windows 11, or PowerShell 7 from the Microsoft Store. We used Microsoft's `.msi` for 7.6 and its `.zip` for 7.7, which doesn't come as an `.msi`.

# App Control for Business evidence

Tested on 23 December 2026 (Australian time) on a temporary Windows Server 2025 machine with Windows PowerShell 5.1, since deleted. `Show-LanguageMode.ps1` was signed by the Brigalow portal with the HSM key. It prints how much freedom Windows gives it: `FullLanguage` means no limits, and `ConstrainedLanguage` means it can't call Windows or .NET code freely.

| | `AllSigned` only | `AllSigned` and App Control |
| --- | --- | --- |
| Signed script | Runs, full freedom | Runs, full freedom |
| Altered or unsigned script | Doesn't run | Doesn't run |
| Altered or unsigned script, started with `-ExecutionPolicy Bypass` | **Runs, full freedom** | Runs, but restricted |
| Unsigned program (`.exe`) | Runs | Doesn't run |

- One extra word on the command line gets past `AllSigned` when it's set on the machine itself. When Group Policy sets `AllSigned`, [that flag doesn't work](../windows-lab/README.md#scripts). Piping the text into PowerShell still does. App Control applied its limits either way.
- App Control doesn't stop an unsigned script outright. It restricts what the script can do. Use both settings.
- **Artifact Signing works with App Control.** Windows accepted that script by the profile's permanent identity (event 8037), so daily certificate changes don't matter there. `AllSigned` still refused it.
- **Control:** with the same rules naming a different publisher and profile, Windows trusted neither signed script (event 8029).

`results.json` has every result.

## How the policy was built

This starts from Microsoft's `AllowMicrosoft` example, which trusts everything Microsoft signs. That's fine for a test. A real policy needs its own design, including Microsoft's recommended block rules, and should run in audit mode first.

```powershell
$p = 'C:\policy.xml'
Copy-Item C:\Windows\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml $p
Set-CIPolicyIdInfo -FilePath $p -PolicyName 'Script signing' -ResetPolicyId
Set-RuleOption -FilePath $p -Option 0            # check programs and scripts, not only drivers
Set-RuleOption -FilePath $p -Option 3 -Delete    # enforce; leave this line out to audit only
Set-RuleOption -FilePath $p -Option 11 -Delete   # keep script enforcement on
Add-SignerRule -FilePath $p -CertificatePath C:\issuing-ca.cer -User
```

Then narrow the new rule in `policy.xml` to your publisher, so that other certificates from the same authority aren't trusted:

```xml
<Signer ID="ID_SIGNER_S_1" Name="Your issuing CA">
  <CertRoot Type="TBS" Value="..." />
  <CertPublisher Value="Your script signing certificate's name" />
</Signer>
```

A renewed certificate with the same name and issuer keeps working. Convert it with `ConvertFrom-CIPolicy` and load it with `CiTool --update-policy`.

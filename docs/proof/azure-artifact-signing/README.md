# Azure Artifact Signing evidence

Made on 23 December 2026 (Australian time). A script was uploaded to the Brigalow test deployment in Australia East, checked, run in the sandbox and signed by an Azure Artifact Signing profile in Japan East. It took 56 seconds from upload to signed.

The profile is a *Private Trust* one, so Windows trusts it only where you install the root below. Microsoft holds the key. The certificate lasted three days; the timestamp keeps the signature valid after that.

| File | What it is |
| --- | --- |
| `Get-Total.ps1` | The signed, timestamped script |
| `microsoft-private-root.der` | Microsoft's root for Private Trust profiles |
| `windows-results.json` | What Windows PowerShell did with it |

## Check it yourself

You need OpenSSL, [osslsigncode](https://github.com/mtrojnar/osslsigncode) and internet access for revocation lists. From this folder, on macOS:

```bash
openssl x509 -inform DER -in microsoft-private-root.der -out /tmp/microsoft-private-root.pem
osslsigncode verify -CAfile /tmp/microsoft-private-root.pem -TSA-CAfile /etc/ssl/cert.pem -in Get-Total.ps1
```

On Debian and Ubuntu, use `/etc/ssl/certs/ca-certificates.crt` instead of `/etc/ssl/cert.pem`.

## What Windows did

Windows Server 2022 container, PowerShell 5.1, execution policy `AllSigned`:

| Trusted on the computer | Signed script | Altered or unsigned copy |
| --- | --- | --- |
| Nothing | Not trusted, didn't run | Didn't run |
| Microsoft's private root | `Valid`, but **didn't run** | Didn't run |
| The root and that day's publisher certificate | `Valid`, ran | Didn't run |

The middle row matters: see [using it with PowerShell](../../script-portal.md#artifact-signing-and-allsigned).

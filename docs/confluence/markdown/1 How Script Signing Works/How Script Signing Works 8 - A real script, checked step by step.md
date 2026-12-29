# How Script Signing Works 8 - A real script, checked step by step

This is one of the scripts Brigalow signed in Azure. It’s in the public repository, in `docs/proof/azure-australia-east`, so you can repeat this yourself.

**The script** adds up some numbers:

``` powershell
param([string]$Name = "team")
$total = 1..10 | Measure-Object -Sum
Write-Output "Hello $Name, the total is $($total.Sum)"
```

**What Brigalow decided:** nothing risky found, so it was signed automatically. That took about a minute from upload. A new site sends every script to a reviewer until you choose otherwise.

**What was added:** a block that starts like this and runs for about 60 lines.

```text
# SIG # Begin signature block
# MIIL2QYJKoZIhvcNAQcCoIILyjCCC8YCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
```

**Checking it.** This uses `osslsigncode`, an independent tool that has nothing to do with Brigalow:

``` bash
openssl x509 -inform DER -in test-root.der -out /tmp/root.pem
osslsigncode verify -CAfile /tmp/root.pem -in Get-Total.ps1
```

The parts of the answer that matter:

```text
Current message digest    : BD0B0978F31AC2F05C91407BCA5CAEE0D38E2D19...
Calculated message digest : BD0B0978F31AC2F05C91407BCA5CAEE0D38E2D19...

Subject: CN=Yuma IT Script Signing (test),O=Yuma IT
Issuer : CN=Yuma IT Brigalow Test Root,O=Yuma IT

Signature verification: ok
```

That’s the test certificate we used. On your site, it has your organisation’s name.

| Line | What it tells you |
|----|----|
| **Current** and **Calculated** match | The script hasn’t changed since it was signed |
| **Subject** | Who signed it |
| **Issuer** | Who vouches for them |
| **Signature verification: ok** | The signature is genuine, and leads back to that authority |

**Try breaking it.** Change one letter in the script and run the check again. The two digests no longer match, and it fails.

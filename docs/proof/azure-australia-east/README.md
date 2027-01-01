# Azure signing evidence

Made on 23 December 2026 (Australian time) by the test deployment in Azure Australia East. The keys are non-exportable 3072-bit RSA keys in Azure Key Vault Premium (HSM). The certificates come from a throwaway test CA, so nothing here is publicly trusted. That CA's private key has been destroyed.

| File | What it is |
| --- | --- |
| `Get-Total.ps1`, `Get-Total-Utf8.ps1`, `Get-Total-Utf16.ps1` | Scripts uploaded to the portal, checked, sandboxed and signed. ASCII, UTF-8 with BOM, and UTF-16 |
| `Restart-Spooler.ps1` | A script held for review, then signed after a second account approved it. Timestamped |
| `Get-Total-Timestamped.ps1` | A script signed automatically, with a timestamp |
| `release-notes.txt`, `release-notes.txt.p7s` | A normal file and its detached signature, made with `brig sign` |
| `test-root.der`, `script-publisher.der` | The public certificates |
| `portal-results.json` | What the portal decided about each upload, and why |
| `approval-results.json` | What happened when two accounts, the owner's and a test user's, submitted scripts and approved each other's |
| `windows-results.json` | What Windows PowerShell did with each file |

## Check it yourself

You need OpenSSL 3.0 or later and [osslsigncode](https://github.com/mtrojnar/osslsigncode). From this folder:

```bash
openssl x509 -inform DER -in test-root.der -out /tmp/brigalow-test-root.pem
osslsigncode verify -CAfile /tmp/brigalow-test-root.pem -in Get-Total.ps1
openssl cms -verify -binary -inform DER -in release-notes.txt.p7s -content release-notes.txt \
  -CAfile /tmp/brigalow-test-root.pem -no-CApath -no-CAstore -purpose any -out /dev/null
```

For the timestamped scripts, also give the tool your system's trusted roots. The path below is for macOS; on Debian and Ubuntu it is `/etc/ssl/certs/ca-certificates.crt`. The tool fetches the timestamp service's revocation list, so it needs internet access:

```bash
osslsigncode verify -CAfile /tmp/brigalow-test-root.pem -TSA-CAfile /etc/ssl/cert.pem -in Restart-Spooler.ps1
```

If it says it can't decode the revocation list, download the list yourself and add it:

```bash
curl -s http://crl.sectigo.com/SectigoPublicTimeStampingCAR41.crl | openssl crl -inform DER -out /tmp/tsa-crl.pem
osslsigncode verify -CAfile /tmp/brigalow-test-root.pem -TSA-CAfile /etc/ssl/cert.pem -TSA-CRLfile /tmp/tsa-crl.pem -in Restart-Spooler.ps1
```

Don't install the test root on a computer you care about.

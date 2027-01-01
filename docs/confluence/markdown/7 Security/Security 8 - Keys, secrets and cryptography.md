# Security 8 - Keys, secrets and cryptography

| Item | What we use |
|----|----|
| The portal’s signing key | RSA 3072-bit, made in Azure Key Vault Premium’s HSM, non-exportable |
| Fingerprints | SHA-256 |
| Signature format | Microsoft Authenticode, in CMS (PKCS \#7), for scripts, programs and installers. Installers also get `MsiDigitalSignatureEx`, which covers the names, sizes and times of what’s inside. Office macros use Microsoft’s V3 macro signature |
| Timestamps | RFC 3161, from up to four services. Each one’s certificate is pinned. An answer that doesn’t fit is never used, and the audit log names the service |
| Connections | HTTPS or TLS with certificate checking, with three exceptions inside Azure. HTTPS from browsers ends at Azure’s own front door for the site, which passes requests on to Brigalow over plain HTTP. Files go to the sandbox over plain HTTP, and only Brigalow’s own network can reach it. Set-up jobs encrypt their connection to the database, but don’t check its certificate |
| Audit chain | SHA-256 over a standard form of each entry (RFC 8785) |

Brigalow doesn’t contain any home-made cryptography. It uses published Rust libraries and the HSM.

| Secret | Where it’s kept | Who can read it |
|----|----|----|
| Signing key | HSM | Nobody |
| Database password for the website | Key Vault | Brigalow, and database set-up jobs |
| Database owner’s password | Key Vault | Database set-up jobs only. The website can’t |
| Password for fetching the sandbox image. It can fetch that one image and nothing else | Key Vault | Brigalow |
| Threat feed passwords | Key Vault. Brigalow reads one each time it updates that list, and keeps no copy | Brigalow |
| The webhook’s key | Key Vault. Brigalow reads it for each event, and keeps no copy. The system that gets the events has it too | Brigalow |

The vault protects all of them the same way:

- **It’s closed to the internet.** Only Brigalow’s own network can reach it.
- **Nobody is given a role that opens it.** The tool makes each password in memory and passes it straight to Azure, so no person or file ever has it.
- **Each identity can read only the passwords it needs.** Set-up jobs use a separate identity, which code inside the job can’t use.
- **Every use is logged,** and nothing can be deleted for good until its recovery period ends.

Everything else on Azure signs in as a managed identity, with no password at all. That includes the audit log’s connection to Microsoft Sentinel. The log workspace refuses shared keys.

> **Warning:** Someone with **Owner** on the resource group can give themselves access to the vault. Someone with **Contributor** can read the passwords the website is using, and change what it runs. Treat both roles like administrator access to Brigalow, and make them temporary.

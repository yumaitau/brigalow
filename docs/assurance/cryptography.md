# Cryptographic inventory

How Brigalow 1.121 uses cryptography. It answers ism-2083. Brigalow has no cryptography of its own: it uses the libraries named here, and the key service you choose.

## What it uses

| Purpose | Algorithm | Done by | Where the key is | Who changes it |
| --- | --- | --- | --- | --- |
| Signing files, on Azure | RSA 3072 (PKCS #1 v1.5, as Authenticode needs) with SHA-256. A policy can choose SHA-384 or SHA-512 for uploaded scripts, programs and installers. Macros, and what a pipeline signs by its hash, always get SHA-256 | Azure Key Vault Premium, in its HSM | In the HSM. It can't be exported | A key custodian, with a new key and certificate ([SOP 8](../documents/Brigalow-Standard-Operating-Procedures.pdf)) |
| Signing files, with your own HSM | RSA 3072, with the same choice, or ECDSA P-256 with SHA-256 | Your HSM, through PKCS #11 | In the HSM, marked as not extractable | The same |
| Signing files, with Azure Artifact Signing (optional) | RSA 3072 with SHA-256 | Microsoft's service. Japan East is the closest region | With Microsoft | Microsoft, about once a day |
| Checking a signature before giving the file out | The same, and the certificate chain | `rsa` 0.10.0, `p256` 0.14.0, `rustls-webpki` 0.103 | Public keys only | |
| The private authority tool, `brigalow-ca` (optional): certificates and lists of revoked ones | ECDSA P-256 with SHA-256 | Your HSM | In the HSM | Whoever runs the authority ([how](../private-ca.md)) |
| Your authority's list of revoked certificates (optional) | Whatever your authority signs it with. RSA, and ECDSA with P-256 or P-384, work | Read and checked with `rustls-webpki` 0.103 | With your authority | Your authority |
| Timestamps (optional) | RFC 3161 with SHA-256. The signature is whatever the service uses | The timestamp service | With that service. Brigalow only trusts the one certificate you give it for each service | Whoever runs your server |
| Fingerprints of files | SHA-256 | `sha2` 0.10.9 and 0.11.1 | None | |
| Linking audit entries | SHA-256 over each entry (RFC 8785) | `sha2` | None | |
| Signed audit checkpoints (optional) | RSA 3072 in Key Vault, or RSA 3072 or ECDSA P-256 in your HSM | Your HSM or Key Vault. Checked with `rsa` or `p256` | In the HSM | Whoever runs your server |
| Sessions and API tokens | 256 random bits. Only a SHA-256 hash is stored | The operating system's random numbers | Nobody has it after it's shown once | They end by themselves: a session after one hour, a token after 30 days at most |
| Answers from your identity provider, and builds' identities | RS256 (RSA with SHA-256) | `jsonwebtoken` 11.1.0 with `aws-lc-rs` 1.19.0 | Public keys from your provider | Your provider |
| Webhooks (optional) | HMAC with SHA-256 | `hmac` | Key Vault, or a file only Brigalow can read | Whoever runs your server |
| Connections out | TLS 1.2 or 1.3. AES-GCM first, ChaCha20-Poly1305 also accepted. Keys are agreed with X25519 first, then P-256 or P-384 | `rustls` 0.23.46 with `ring` 0.17.14 | Public certificates | |
| Connections from browsers, on Azure | Chosen by Azure's front door for the site | Azure Container Apps | With Microsoft | Microsoft |
| Connections from browsers, with Docker | TLS 1.2 or 1.3 | nginx, with your certificate | A file on the server | Whoever runs your server |
| Database and its backups, on Azure | Azure's storage encryption | Azure | With Microsoft | Microsoft |

## What it reads, and never makes

| Purpose | Algorithm | Why |
| --- | --- | --- |
| Comparing files with threat lists | MD5 and SHA-1, next to SHA-256 | Many lists still publish those. Brigalow trusts nothing because of them |
| Reading Office files and installers | Whatever they already contain | To show it to a reviewer |
| Certificate requests sent to the private authority tool | RSA 3072, ECDSA P-256 and Ed25519 | It signs the certificate for that key |

## Ready for post-quantum algorithms?

**No.** A file's signature only helps if Windows can check it, and Brigalow only signs with keys in an HSM. Azure Key Vault doesn't offer ML-DSA keys for use yet, though Microsoft has published a preview of the interface. Recent Windows is reported to sign with ML-DSA, and we haven't tried it. Brigalow's list of algorithms is fixed in its source, so adding one is a new version and not a setting. [The plan](../decisions/0020-post-quantum.md) has the order, and what each step waits for.

ism-1917 asks for ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by 2030. A policy can already ask for SHA-384 or SHA-512 in the signatures of uploaded scripts, programs and installers. Everything else still uses SHA-256. Put the rest in your transition plan (ism-2073), and keep timestamps on, because they show that a signature was made before an algorithm became weak.

## What to check in your own installation

- **Ed25519 is in the source for a lab.** A production site can't sign with it.
- **Connections inside Azure that aren't checked or encrypted by Brigalow** are listed under [Connections](connections.md#inside-the-installation).
- The versions above are from `Cargo.lock`. `cargo tree` in the source shows what uses each one.

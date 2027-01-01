# Keys, signatures and file formats

This library holds signing keys, makes signatures, and reads the files Brigalow signs. It never exports a private key.

## Where keys can live

`KeyBackend` can generate a key, give its public half, sign a digest or message, and disable a key for good. Backends that can't create keys look up existing ones by ID.

| Backend | Module | Keys | Use |
| --- | --- | --- | --- |
| PKCS#11 HSM | `pkcs11` | RSA-3072, P-256 | Production |
| Azure Key Vault HSM | `azure` | RSA-3072, already in the vault | Production |
| Azure Artifact Signing | `artifact_signing` | RSA-3072, held by Microsoft, with a certificate that changes daily | Production, beside Key Vault |
| Software | `software` | RSA-3072, P-256, Ed25519 | Lab mode and tests only. Lost when the process ends |
| Mock remote signing service | `csc_mock` | RSA-3072 | Lab mode only |

- PKCS#11 uses an existing token with the exact label you give, and makes sensitive, non-extractable keys named by UUID. It never sets up a token or falls back to software. `pkcs11/connection.rs` decides when a session is lost, when to log in again and when to stop ([for operators](../../docs/operations.md#when-the-connection-to-an-hsm-is-lost)).
- Ed25519 signs the digest bytes as a message, not Ed25519ph. Protocols such as certificate requests use message signing.

## Certificates, signatures and timestamps

- **Certificates.** Certificate requests use RustCrypto encoders. An imported certificate must match the key, and `rustls-webpki` checks its path and that it allows code signing. A chain to no configured root is `untrusted`. The server decides whether a configured root is `private` or `external-ca`.
- **Detached CMS** supports RSA and P-256 with SHA-256. Raw signatures also support Ed25519.
- **RFC 3161 timestamps** use `x509-tsp` and `cms`, verified HTTPS and one pinned signer. The nonce, fingerprint, attributes, certificate path, time and signature are all checked. The server decides whether a timestamp is required.
- **Private CA and provenance** are in `private_ca` and `attestation`.

## Files

| Module | Reads and signs |
| --- | --- |
| `authenticode` | PowerShell scripts |
| `office` | Macros in Office files. It writes a new macro project from the source, and signs that ([why](../../docs/decisions/0006-office-macros.md)) |
| `program` | `.exe`, `.dll` and `.msi` files ([how](../../docs/decisions/0007-programs.md)) |
| `artifact` | Picks the right one from the file's name |

`office` and `program` read files that may be hostile, so they're safe Rust, check every number before using it, and are fuzzed.

## Tests

`cargo test -p brigalow-crypto` makes its own keys and checks results with OpenSSL. These need more:

- `--features tool-tests --test authenticode` checks signed scripts, programs and installers with `osslsigncode`.
- `scripts/e2e.sh --context <context>` runs `pkcs11-tests` in a throwaway SoftHSM container.

OpenSSL needs `-purpose any` for detached CMS, because these are code-signing certificates, not email ones. No test contacts a real CA or signing service.

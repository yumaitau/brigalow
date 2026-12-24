# How Script Signing Works 11 - Words you'll hear

| Word | Meaning |
|----|----|
| **AllSigned** | A PowerShell setting that refuses scripts without a trusted signature |
| **App Control for Business** | A Windows feature that controls which programs and scripts can run. It used to be called Windows Defender Application Control (WDAC) |
| **Authenticode** | Microsoft’s standard for signatures on programs and scripts |
| **Certificate** | A file that says who a public key belongs to, and who vouches for that |
| **Certificate authority (CA)** | Whoever issues certificates. Many organisations run their own |
| **Download mark** | A note Windows keeps with a downloaded file, so it can be more careful with it. Microsoft calls it the Mark of the Web |
| **Fingerprint, hash, digest** | Three words for the number worked out from a file’s contents |
| **Group Policy** | How an IT team sends the same settings to many Windows computers |
| **HSM** | Hardware security module. It uses keys without ever giving them out |
| **Installer** | A file that puts a program on a computer. Brigalow signs the `.msi` kind |
| **Macro** | A small program inside a Word, Excel or PowerPoint file, written in a language called VBA |
| **Private key** | The half that makes signatures. Kept secret |
| **Public key** | The half that checks signatures. Safe to share |
| **Root certificate** | The top of the chain. A computer that trusts it trusts what it vouches for |
| **Sandbox** | A sealed, throwaway computer where Brigalow tries a script |
| **SHA-256** | The method used to work out the fingerprint |
| **SIEM** | Your security team’s system for watching logs, such as Microsoft Sentinel |
| **Timestamp** | Independent proof of when something was signed |
| **V3 signature** | Microsoft’s newest kind of signature for macros. Older kinds had a flaw that let someone change a signed macro |

# 0020: Sign with ML-DSA

Date: 1 January 2027. Status: **proposed. None of this is built.** Brigalow signs with RSA 3072 or ECDSA P-256. SHA-384 and SHA-512, the first step below, came with 1.115.

## Why

A large enough quantum computer could work out an RSA or ECDSA private key from the public one. Nobody has one today. Whoever did could sign a script as you.

The [ISM of December 2026](../assurance/ism-mapping.md) asks for support for ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by no later than 2030 (ism-1917), and for a transition plan (ism-2073). ASD's [planning guide](https://www.cyber.gov.au/publication/planning-for-post-quantum-cryptography) recommends that organisations stop using RSA and ECDSA by the end of 2030. Its steps are a plan by the end of 2026, a start on the most important systems by the end of 2028, and the rest by the end of 2030.

**Signatures aren't as urgent as encryption.** Somebody can record encrypted data now and read it later. Nobody can use a future computer to change what Windows checked last year. But scripts signed today may still be running in 2031, and they'll need new signatures by then.

## Who has to be ready

A signature is only useful if every computer that runs the file can check it. We looked on 1 January 2027. **Most of this comes from other companies' pages, and we've tried none of it.**

| | What we found | What's missing |
| --- | --- | --- |
| The standard | ML-DSA is FIPS 204, from 2024 | Nothing |
| Windows, for signing and checking | Recent Windows 11 and its `signtool` are reported to sign with ML-DSA, and so are PowerShell's own commands. Microsoft says that [Windows' own signing moves in 2027](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/08/next-generation-code-signing) | We found nothing that says Office and App Control accept those signatures, or what older versions of Windows do with them |
| Azure Key Vault and Managed HSM | Microsoft's [public description of the next interface](https://github.com/Azure/azure-rest-api-specs/tree/main/specification/keyvault/data-plane/Keys/preview/2026-07-01-preview) has ML-DSA-44, 65 and 87 keys, as a preview. One developer reports that live vaults still refuse them | A vault that makes one, and a date. This is where most of our keys would be |
| HSM makers | At least one documents ML-DSA with Authenticode | Each maker's PKCS #11 support, tried with the real device |
| Certificate authorities | Windows Server 2025's own authority can issue ML-DSA certificates since an update in 2026 | Your authority, and its root on every computer |
| Timestamp services | We didn't look | A timestamp signed with RSA is only as strong as RSA |

**Azure Key Vault is the thing to wait for.** Brigalow never falls back to a key in software, so there's nothing to build on Azure until Microsoft offers these keys.

## What we propose

### Now: SHA-384 and SHA-512

**Done in 1.115, for scripts, programs and installers.** They're on the ISM's list, and today's RSA keys can use them. Each policy has its hash, and each request keeps the one it was signed with, which the larger change needs too. Windows and PowerShell accept such files. Macros keep SHA-256, because we haven't tried Office with another hash. App Control still has to be tried.

### Next: a list of algorithms that can grow

- The algorithm becomes part of the key's record, the policy and the audit entry, with a rule for each: which hash, how long a signature is, which certificates fit.
- An older version that meets an algorithm it doesn't know refuses the key, and says why. It mustn't guess.
- `brig verify` and the signing report name the algorithm of every file, so that an organisation can see what still has to be signed again.

### Then, when a vault or an HSM has the keys: ML-DSA-87

- **ML-DSA-87 only.** The ISM prefers it, and ML-DSA-65 stops being approved after 2030.
- The signature is made in the HSM. If the device wants the whole message and not its hash, the file's signed attributes are short enough to send.
- A file signed with ML-DSA carries about 7 KB more for each certificate and signature. A chain of three is over 20 KB. PowerShell writes that as text at the end of a script, so a one-line script becomes a long file. Editors, Git and size limits need a look.

### Two signatures on one file, for the years in between

Windows lets a program carry more than one signature. If old computers go by the first one and new ones can require the second, an organisation can move without a single big day. **We have to prove that with each kind of file.** A PowerShell script has one signature block, so it may have to be one or the other.

ASD doesn't recommend mixing old and new algorithms, and doesn't forbid it. So this is a bridge with an end date, if we need it at all.

### Everything else that uses RSA or ECDSA

| | What to do |
| --- | --- |
| Connections (TLS) | `rustls` can use ML-KEM-768 with X25519, but we believe only with `aws-lc-rs`. Brigalow's connections use `ring`, and it already has `aws-lc-rs` for checking sign-ins. Changing one for the other is a job of its own. ML-KEM-1024, which the ISM prefers, needs a look too |
| Signed checkpoints of the audit log | The same change as for files. Old checkpoints need signing again before 2030, or a long-lived log loses its proof |
| The identity provider's answers and builds' identities | Theirs to change. Brigalow has to accept the new kinds |
| The private authority tool | New certificates with ML-DSA-87 |
| The links in the audit log, and the fingerprints of files | SHA-256 is allowed today. The ISM's guidelines say that it won't be approved beyond 2030, so these move to SHA-384 or SHA-512 too. Old entries keep the links they have |
| Webhooks | HMAC with SHA-256, with the same end date. They need a second signature next to the old one, so that receivers can change in their own time |

## Order, and what each step waits for

| By | What | Waits for |
| --- | --- | --- |
| The next versions | SHA-384 and SHA-512, and an inventory in the signing report | Our own tests in Windows |
| End of 2027 | The list that can grow, and ML-KEM for connections | Nothing |
| 2028 | ML-DSA-87 in a lab with an HSM that has it, on every kind of file | An HSM, or a maker's simulator |
| When the vault has it | ML-DSA-87 on Azure | Microsoft |
| Before the end of 2030 | Every file that's still in use signed again | Your computers, your authority, and time |

These are aims, and nobody has promised them. They depend on companies we don't control.

## What we won't do

- Write the algorithm ourselves, or use a library that nobody has checked for this.
- Keep an ML-DSA key in software in production because the HSM doesn't have it yet.
- Say that Brigalow is "quantum safe". A file is as strong as its weakest certificate, timestamp and computer.

## What you can do today

1. Keep timestamps on. They show that a file was signed while RSA was still sound.
2. Put Brigalow in your transition plan, with the [cryptographic inventory](../assurance/cryptography.md).
3. Ask your certificate authority and your HSM's maker for their dates.
4. Run the [signing report](../guides/signing-report.md) once a year, so you know how many files would need a new signature.

## Where we looked

- ASD: [planning for post-quantum cryptography](https://www.cyber.gov.au/publication/planning-for-post-quantum-cryptography), [questions to ask vendors](https://www.cyber.gov.au/sites/default/files/2026-11/Post-quantum%20questions%20to%20ask%20your%20vendors%20(November-2026).pdf), [ISM guidelines for cryptography](https://www.cyber.gov.au/ism/2026-09/guidelines-for-cryptography)
- Azure: [an answer on Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/6090171/post-quantum-options-and-backup-recovery-in-azure), 3 December 2026
- Windows: [Thales on Authenticode](https://www.thalesdocs.com/gphsm/integrations/guides/microsoft_authenticode/index.html), [Encryption Consulting on Windows Server's authority](https://www.encryptionconsulting.com/ml-dsa-support-for-your-microsoft-pki/)

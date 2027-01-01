# 0020: Sign with ML-DSA

Date: 1 January 2027. Status: **proposed. None of this is built, and Brigalow doesn't support post-quantum algorithms.** It signs files with RSA 3072, and separate signatures with RSA 3072 or ECDSA P-256. SHA-384 and SHA-512, the first step below, came with 1.115.

## Why

A large enough quantum computer could work out an RSA or ECDSA private key from the public one. Nobody has one today. Whoever did could sign a script as you.

The [ISM of December 2026](../assurance/ism-mapping.md) asks for support for ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by no later than 2030 (ism-1917), and for a transition plan (ism-2073). ASD's [planning guide](https://www.cyber.gov.au/publication/planning-for-post-quantum-cryptography) recommends that organisations stop using RSA and ECDSA by the end of 2030. Its steps are a plan by the end of 2026, a start on the most important systems by the end of 2028, and the rest by the end of 2030.

**Signatures aren't as urgent as encryption.** Somebody can record encrypted data now and read it later. Nobody can use a future computer to change what Windows checked last year. But scripts signed today may still be running in 2031, and they'll need new signatures by then.

## Who has to be ready

A signature is only useful if every computer that runs the file can check it. We looked on 1 January 2027. **Most of this comes from other companies' pages, and we've tried none of it.**

| | What we found | What's missing |
| --- | --- | --- |
| The standard | ML-DSA is FIPS 204, from 2024 | Nothing |
| Windows and Office, for checking | Microsoft says that Windows' cryptography has ML-DSA, and that [Windows' own signing moves in 2027](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/08/next-generation-code-signing). **App Control's rules for who signed a file only work with RSA** | See [the next section](#what-windows-and-office-check-today) |
| Azure Key Vault and Managed HSM | Microsoft's [public description of the next interface](https://github.com/Azure/azure-rest-api-specs/tree/main/specification/keyvault/data-plane/Keys/preview/2026-07-01-preview) has ML-DSA-44, 65 and 87 keys, as a preview. One developer reports that live vaults still refuse them | A vault that makes one, and a date. This is where most of our keys would be |
| HSM makers | [PKCS #11 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html) has ML-DSA, and became a standard on 3 June 2026. [Thales](https://www.thalesdocs.com/gphsm/integrations/guides/microsoft_authenticode/index.html) and [Entrust](https://nshielddocs.entrust.com/interops-docs/ms-authenticode/pq_procedures.html) each describe ML-DSA with Authenticode, through Windows and not through PKCS #11 | Each maker's PKCS #11 support, tried with the real device |
| Certificate authorities | [Windows Server 2025's own authority](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview) can issue ML-DSA certificates for code signing, with the update of May 2026 | Your authority, and its root on every computer |
| Timestamp services | We didn't look | A timestamp signed with RSA is only as strong as RSA |

**Azure Key Vault is the first thing to wait for.** Microsoft's [list of keys](https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details), dated 17 November 2026, has RSA and elliptic curves for signing, and no ML-DSA. Brigalow never falls back to a key in software, so there's nothing to build on Azure until Microsoft offers these keys. **App Control is the second.** A signature that it can't use is no help to an organisation that relies on it.

## What Windows and Office check today

We read the makers' own pages on 1 January 2027. **Confirmed** means that Microsoft's documentation says so. **Tested** means that we did it, and the link says how. **Unverified** means that we found nothing from Microsoft either way, so don't plan on it.

| What checks the file | RSA with SHA-256, as now | RSA with SHA-384 or SHA-512 | ECDSA | ML-DSA |
| --- | --- | --- | --- | --- |
| **Windows,** when it's asked about a program's or an installer's signature | [Tested](../proof/windows-lab/README.md#on-windows) | Confirmed, for Windows 11, and Windows 10 with the November 2022 update [1]. [Our own test](../../scripts/windows/test_hashes.ps1) of it runs on GitHub's Windows computers | Unverified. We haven't looked further, because Brigalow signs files with RSA only | **Unverified.** Microsoft says that Windows' cryptography and its certificate functions have ML-DSA [2]. We found no page that says Windows accepts a *file* signed with it. Entrust shows `signtool` signing a program with it on Windows Server 2025 |
| **PowerShell,** with `AllSigned` | [Tested](../proof/group-policy/README.md) | Microsoft says it depends on the version of Windows [3]. [The same test](../../scripts/windows/test_hashes.ps1) covers Windows PowerShell and PowerShell 7 | Unverified | **Unverified.** One company that sells certificate services [reports that it works](https://www.encryptionconsulting.com/ml-dsa-support-for-your-microsoft-pki/) on Windows 11 24H2 and 25H2 |
| **App Control,** with a rule for who signed | [Tested](../proof/app-control/README.md) | Unverified for files. Microsoft allows all three for signing the *policy* itself [4] | **Confirmed that it doesn't work.** Windows records `VerificationError = 23` [5] [6] | **No, going by Microsoft's words:** these rules "only work with RSA cryptography with a maximum key length of 4096 bits" [5]. The page doesn't name ML-DSA, and we haven't tried it |
| **App Control,** with a rule for one exact file | The signature doesn't matter. Microsoft suggests this for files with ECDSA signatures [5] | The same | The same | The same |
| **Office,** for macros with the V3 signature | [Tested in Office 2024](../proof/office-macros/README.md), and [in Excel in Microsoft 365 Apps](../proof/microsoft-365-apps/README.md) | Microsoft has a setting that makes Office *sign* with SHA-384 or SHA-512 [7]. Whether every version accepts those with only V3 allowed is unverified | Unverified | **Unverified.** Neither of Microsoft's pages on signing macros names it [7] [8] |
| **Older Windows** that gets a file signed with ML-DSA | Not a question | Not a question | Not a question | **Unverified.** Microsoft lists Windows 11 26H2, and 24H2 and 25H2 with an update of October 2025, for its authority's ML-DSA certificates [9]. Expect anything older not to know it |

Microsoft's pages, with the date each one has:

1. [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool), 28 October 2026
2. [Cryptography and certificate management](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/cryptography-certificate-mgmt), 13 November 2026
3. [Set-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), 7 March 2025
4. [Create a code signing certificate for App Control](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/create-code-signing-cert-for-appcontrol), 11 September 2024
5. [App Control policy rules and file rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create), 28 October 2026
6. [App Control known issues](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/known-issues), 19 March 2025
7. [Digitally sign your VBA macro project](https://support.microsoft.com/en-us/office/vba/digitally-sign-your-vba-macro-project), 29 June 2026. The setting is `V1HashEnhanced`
8. [Upgrade macros to the V3 signature](https://support.microsoft.com/en-us/servicing/office/hotfix/upgrade-signed-office-vba-macro-projects-to-v3-signature-kb5000676), 17 January 2024
9. [Post-quantum cryptography in Active Directory Certificate Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/post-quantum-cryptography-overview), 12 May 2026

**What follows from it:** files need an RSA signature for as long as App Control decides what runs by who signed it. Look at the fifth page again before each step below.

## What stops it in our own code

Line numbers are from commit `449056fd`, 1 January 2027. None of these is a setting.

| What | Where |
| --- | --- |
| There are three algorithms, in a fixed list: RSA 3072, P-256 and Ed25519 | [`keys.rs:7`](../../crates/brigalow-core/src/keys.rs#L7), read from a form in [`manage.rs:1403`](../../crates/brigalow-server/src/manage.rs#L1403) |
| Every signature in a script, macro, program or installer has to be RSA. The code reads the certificate's key as RSA, and writes RSA's name in the signature | [`authenticode.rs:353`](../../crates/brigalow-crypto/src/authenticode.rs#L353) and [366](../../crates/brigalow-crypto/src/authenticode.rs#L366) |
| The backend is given a hash. ML-DSA signs the whole message, or needs a form of its own for a hash | `sign_digest` in [`lib.rs:64`](../../crates/brigalow-crypto/src/lib.rs#L64) |
| Key Vault: every key is taken to be RSA 3072, and only RSA's three names are sent | [`azure.rs:335`](../../crates/brigalow-crypto/src/azure.rs#L335) and [342](../../crates/brigalow-crypto/src/azure.rs#L342) |
| PKCS #11: only RSA and elliptic curve keys are made and used. The library we use, `cryptoki` 0.12.1, already has names for ML-DSA | [`pkcs11.rs:186`](../../crates/brigalow-crypto/src/pkcs11.rs#L186) and [232](../../crates/brigalow-crypto/src/pkcs11.rs#L232) |
| A certificate's key has to be one of the same three | [`private_ca.rs:306`](../../crates/brigalow-crypto/src/private_ca.rs#L306) |
| Certificate chains are checked with `ring`, which has no ML-DSA | [`Cargo.toml:35`](../../crates/brigalow-crypto/Cargo.toml#L35), [`certificates.rs:157`](../../crates/brigalow-crypto/src/certificates.rs#L157) |
| A timestamp has to be signed with RSA or ECDSA | [`timestamp.rs:197`](../../crates/brigalow-crypto/src/timestamp.rs#L197) |
| `brig verify` accepts RSA, and P-256 for separate signatures | [`verify.rs:303`](../../crates/brigalow-crypto/src/verify.rs#L303) |
| Macros always get SHA-256 | [`office/mod.rs:542`](../../crates/brigalow-crypto/src/office/mod.rs#L542) |
| Our module for other tools offers RSA 3072 only | [`ffi.rs:261`](../../crates/brigalow-pkcs11/src/ffi.rs#L261) |
| The log's links use SHA-256, webhooks and outside checks use HMAC with SHA-256, and sign-ins have to be RS256 | [`audit.rs:100`](../../crates/brigalow-core/src/audit.rs#L100), [`notifications.rs:311`](../../crates/brigalow-server/src/notifications.rs#L311), [`gates.rs:130`](../../crates/brigalow-server/src/gates.rs#L130), [`auth/mod.rs:321`](../../crates/brigalow-server/src/auth/mod.rs#L321) |

## What we propose

### Now: SHA-384 and SHA-512

**Done in 1.115, for scripts, programs and installers.** They're on the ISM's list, and today's RSA keys can use them. Each policy has its hash, and each request keeps the one it was signed with, which the larger change needs too. Windows and PowerShell accept such files. Macros keep SHA-256, because we haven't tried Office with another hash. App Control still has to be tried.

### Next: a list of algorithms that can grow

- The algorithm becomes part of the key's record, the policy and the audit entry, with a rule for each: which hash, how long a signature is, which certificates fit.
- An older version that meets an algorithm it doesn't know refuses the key, and says why. It mustn't guess.
- The signing report names the algorithm of every file, as `brig verify` does already, so that an organisation can see what still has to be signed again. Today the report only has the signer's name and when the certificate ends.

### Then, when a vault or an HSM has the keys: ML-DSA-87

- **ML-DSA-87 only.** The ISM prefers it, and ML-DSA-65 stops being approved after 2030.
- The signature is made in the HSM. If the device wants the whole message and not its hash, the file's signed attributes are short enough to send.
- A file signed with ML-DSA carries about 7 KB more for each certificate and signature. A chain of three is over 20 KB. PowerShell writes that as text at the end of a script, so a one-line script becomes a long file. Editors, Git and size limits need a look.

### Two signatures on one file, for the years in between

Windows lets a program carry more than one signature, and `signtool` can add one. Microsoft says that App Control can allow a file with an ECDSA signature if it's also signed with RSA. We'd expect the same for ML-DSA, and nobody has shown it. If old computers go by the first one and new ones can require the second, an organisation can move without a single big day. **We have to prove that with each kind of file.** A PowerShell script has one signature block, so it may have to be one or the other.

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
| Before anybody relies on it | ML-DSA signatures that App Control can use | Microsoft |
| When the vault has it | ML-DSA-87 on Azure | Microsoft |
| Before the end of 2030 | Every file that's still in use signed again | Your computers, your authority, and time |

These are aims, and nobody has promised them. They depend on companies we don't control.

## What we won't do

- Write the algorithm ourselves, or use a library that nobody has checked for this.
- Keep an ML-DSA key in software in production because the HSM doesn't have it yet.
- Say that Brigalow is "quantum safe". A file is as strong as its weakest certificate, timestamp and computer.

## Make a list of what you sign

A transition plan starts with a list: which keys and certificates sign, what they signed, and who looks after it. Two tools can give you the two halves. **They aren't connected.** Neither reads the other's files, and a person puts the halves together.

[Boab](https://github.com/jusso-dev/Boab) is a separate, open source command-line tool for planning this move. We read its documentation on 1 January 2027, at commit `8334825`, and haven't run it for this. It says that it reads source code, TLS servers, folders of certificates, a server's settings and lists of keys from cloud key services. It writes a list as JSON, CycloneDX 1.6, SARIF, Markdown, HTML or PDF, with a priority for each entry and a plan for 2026, 2028 and 2030.

**Its documentation says nothing about reading the signature inside a script, a macro or a program.** So it can list what you sign *with*, and not what you've signed.

| Question | Where the answer is |
| --- | --- |
| Which certificates sign, with which algorithm, and until when? | Boab, from a folder with your **public** certificates |
| Which algorithms do your code and servers use? | Boab |
| Which files are signed, and by whom? | Our [signing report](../guides/signing-report.md), for a whole share. It has the signer's name and when the certificate ends, and **not** the algorithm or a fingerprint |
| Which files did Brigalow sign, and who sent and approved them? | **Signed files**, then **Download for Excel**. For one key, its page has **See the files it signed** |
| Which exact certificate signed one file? | `brig verify --json`. `cert_sha256_hex` is the certificate's SHA-256 fingerprint, and Boab records the same kind of fingerprint |

**How to do it by hand:**

1. Put the public certificates you sign with, and their issuers', in an empty folder. Never a `.pfx` file, or anything else with a private key.
2. With Boab's own commands:

   ```bash
   boab init
   boab system add --name "Script signing" --criticality mission_critical
   boab scan certs ./signing-certificates --system "Script signing"
   boab report --format cbom --output signing.cdx.json
   ```

3. Run the [signing report](../guides/signing-report.md) on your shares, and count the files for each signer.
4. For one file from each signer, run `brig verify --json`, and find the same fingerprint in Boab's list. That ties the certificate to its files.
5. Write the number of files and where they are beside the certificate. That's how much has to be signed again.

Boab can also read a list of keys that you export from Azure Key Vault. Brigalow's own vault is closed to everybody outside its network, so that export doesn't work from an ordinary computer. Use the certificate.

**What would make it easier, and isn't built:** the algorithm and the certificate's fingerprint as columns in the signing report and in **Download for Excel**. After that, a small file with one line for each certificate and its number of files, in a form that Boab agrees to read. It should never have file names, because the lists go to different people.

## What you can do today

1. Keep timestamps on. They show that a file was signed while RSA was still sound.
2. Put Brigalow in your transition plan, with the [cryptographic inventory](../assurance/cryptography.md) and [a list of what you sign](#make-a-list-of-what-you-sign).
3. Ask your certificate authority and your HSM's maker for their dates.
4. Run the [signing report](../guides/signing-report.md) once a year, so you know how many files would need a new signature.

## Where we looked

- ASD: [planning for post-quantum cryptography](https://www.cyber.gov.au/publication/planning-for-post-quantum-cryptography), [questions to ask vendors](https://www.cyber.gov.au/sites/default/files/2026-11/Post-quantum%20questions%20to%20ask%20your%20vendors%20(November-2026).pdf), [ISM guidelines for cryptography](https://www.cyber.gov.au/ism/2026-09/guidelines-for-cryptography)
- Azure: [an answer on Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/6090171/post-quantum-options-and-backup-recovery-in-azure), 3 December 2026
- Windows and Office: the nine pages from Microsoft [above](#what-windows-and-office-check-today)
- Not from Microsoft, so only reports: [Thales](https://www.thalesdocs.com/gphsm/integrations/guides/microsoft_authenticode/index.html) and [Entrust](https://nshielddocs.entrust.com/interops-docs/ms-authenticode/pq_procedures.html) on Authenticode, [Encryption Consulting on Windows Server's authority](https://www.encryptionconsulting.com/ml-dsa-support-for-your-microsoft-pki/)
- Boab: [its introduction](https://github.com/jusso-dev/Boab#readme) and [what each scanner reads](https://github.com/jusso-dev/Boab/blob/main/docs/scanners.md)

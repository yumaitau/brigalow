# 0007: Signing programs and installers

Status: accepted. Built, and off unless a project turns it on. [Tested on Windows Server 2025](../proof/windows-lab/README.md) on 24 December 2026. Date: 24 December 2026.

## Decision

People can upload `.exe`, `.dll`, `.ocx` (ActiveX controls) and `.msi` files, the same way they upload PowerShell scripts.

1. **A person approves every one.** Nobody can read a finished program, and the sandbox runs Linux, so it can't run one either. The checks explain what they can see. They never lead to a signature by themselves.
2. **The uploader has to say where it came from.** That's the main thing a reviewer has to go on, so an upload without it is refused. The answer is kept with the file and in the audit log.
3. **A file that's already signed is refused.** Signing it again would put our name where the maker's was. The page names the publisher and says to trust them instead.
4. **The same key, policies, approvals and audit log as scripts.** The signing key still refuses anything that didn't come through the portal.
5. **At most 50 MB each.** Uploads are kept in the database and checked in memory. For bigger files, a build system can send a fingerprint instead and sign with `osslsigncode` or `jsign` through the [PKCS#11 module](../integrations/pkcs11.md), on Linux. Brigalow doesn't see the file then, so the portal's checks don't apply.

Drivers are refused, because Windows needs Microsoft's signature on them. `.msix`, `.appx`, `.cab` and `.msp` aren't supported yet.

## What a reviewer sees

| | Programs and libraries | Installers |
| --- | --- | --- |
| About it | Maker, product, version, original name, libraries it uses | Maker, product, version, who it installs for, how many files |
| To read | Web addresses | Every command and script it runs, services, Windows settings, files and web addresses |
| Pointed out | No maker named, a well-known maker's name without their signature, packed code, extra data on the end, able to write into other programs, watch keys, change services or use the internet | Anything it runs, and whether it runs as the computer's own account. Services, start-up entries, added certificates, files kept outside the installer |
| Blocked | Known malware, or a match with a threat list | The same, and hidden PowerShell commands, download-and-run, misused tools, changes to Defender, and hijacking another program |

Text found inside a compiled program never blocks it, because it may only be a message. A command an installer would really run can.

## How they're signed

Microsoft Authenticode with SHA-256, or since 1.115 with SHA-384 or SHA-512 if the policy says so, in the same CMS signature as scripts.

- **Programs.** The hash covers the whole file except the checksum and the place for the signature. The file is padded to 8 bytes, the signature goes on the end, and the checksum is worked out again.
- **Installers.** The hash covers every stream and storage. Brigalow also adds `MsiDigitalSignatureEx`, which covers their names, sizes and times. Without it, two files inside an installer could swap names and keep the signature. The signature also carries the installer's file name, because Windows shows the administrator a made-up one otherwise.

`osslsigncode`, which has nothing to do with Brigalow, verifies both and works out the same hashes, including for the real 7-Zip installer and programs. A test repeats this with sample files (AT-PRG-01).

## Reading hostile files

Brigalow's own server reads these files, not the sandbox. So the readers are small, written in safe Rust, and check every number before using it. An installer library was considered for reading and rejected, because it stops the program when a file is malformed. It's used only to build test installers, which also means the reader is tested against someone else's writer. A [fuzz target](../../fuzz/fuzz_targets/programs.rs) damages good files in every build.

What was read is saved when the file is checked, so showing its page never means loading it again. A program gets every checking slot to itself, because checking one holds a few copies in memory.

## What this doesn't do

- **It doesn't show that a program is safe.** A signature means a named person accepted this exact file.
- **It doesn't look inside the files an installer carries.** The malware scan unpacks them, but the rules and the listing don't. Get a program signed before you put it in an installer.
- **It doesn't stop anything by itself.** Windows runs unsigned programs, and altered ones, unless App Control is on. [Our test](../proof/windows-lab/README.md#programs) shows both.
- **It doesn't give public trust.** Windows on other people's computers will still say the publisher is unknown.

## Alternatives

- **Run programs in a Windows sandbox.** It would show more, but needs Windows hosts and licences, and a quiet run proves little. It may come later as extra evidence.
- **Only sign fingerprints from build systems.** That already works and suits teams with a pipeline. It doesn't help people who receive an unsigned installer from a supplier.

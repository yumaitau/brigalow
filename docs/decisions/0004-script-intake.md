# 0004: Opt-in script intake and Azure Key Vault custody

Date: 2026-12-22. Status: accepted.

## Decision

1. Brigalow accepts whole PowerShell scripts through an opt-in portal. Digest-only signing stays the default everywhere else.
2. Portal keys have their own purpose, `intake`. They can't be bound to other policies, and the direct signing API refuses them.
3. The sandbox reports evidence; `brigalow-core` decides. Missing, late, mismatched or incomplete evidence never signs.
4. Automatic signing is an allowlist of known harmless commands, methods and .NET types. High-risk results can't be overridden.
5. PowerShell Authenticode encoding is implemented with the existing `cms` and `der` crates. It adds no cryptography: hashing is RustCrypto and signatures come from the key backend. An independent implementation verifies it in tests.
6. Azure Key Vault is a production backend, limited to enabled, non-exportable `RSA-HSM` 3072-bit keys at an exact version, using a managed identity. There is no client-secret option.

> **24 December 2026:** the portal can now also take [Office macros](0006-office-macros.md) and [programs and installers](0007-programs.md), if a project turns them on. A person approves every one, so point 4 applies only to scripts.

> **25 December 2026:** until now only commands were an allowlist. Methods were a list of known dangerous ones, and a reviewer could always find another. A script could also define a function with the same name as a Windows command, so that Brigalow took the real one for its own. Methods, property changes and types are now allowlists too, and a function counts only where it's certain to be the one that runs. `deploy/sandbox/test_rules.ps1` has every case we know of.

> **26 December 2026:** lists alone weren't enough. Four attempts to get past the check found ways to hide a path, or to bring in another file's code, using only allowed commands. The check now reads a plain part of PowerShell and follows each path back to where it's written. Anything it can't follow goes to a person, and so does any path to another computer. That means more reviews. We think that's the right way to be wrong. The comparison with Windows PowerShell 5.1 assumes Windows is set to a Western European language, as it is in Australia.

## Why

Checking a script needs its contents, so digest-only can't work for this feature. A separate purpose keeps that exception from weakening anything else. The sandbox runs Linux, where a Windows-only action can silently do nothing and look clean, so a quiet run alone can't justify a signature.

Justin approved the Azure deployment on 2026-12-22, in Australian regions only. Azure Artifact Signing is not offered in any Australian region, so it is not used. [Decision 0005](0005-artifact-signing.md) later changed that.

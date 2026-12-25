# Signing a module's formatting files: evidence

Tested on 26 December 2026 on Windows Server 2025 (build 26100), in Windows PowerShell 5.1 and PowerShell 7, with `AllSigned` on. The design is in [decision 0014](../../decisions/0014-formatting-files.md).

We made a small module with four files: its code (`.psm1`), its manifest (`.psd1`), and two formatting files (`.ps1xml`) that say how its results look and add a property to them.

| What was signed | Windows PowerShell 5.1 | PowerShell 7 |
|---|---|---|
| The code and the manifest, but not the formatting files | Loaded without the extra property, with an error | **Nothing loaded.** The module's command didn't exist |
| All four, by Brigalow | Loaded, and everything worked | Loaded, and everything worked |
| All four, then one letter of a formatting file changed | An error: the file "might have been changed by an unauthorized user" | **Nothing loaded** |

`Get-AuthenticodeSignature` said `Valid` for all four files that Brigalow signed, and `HashMismatch` for the changed one. `osslsigncode`, an independent tool, agreed.

Before this, Brigalow couldn't sign formatting files. So anyone who used it with `AllSigned` couldn't use a module that had any.

## How we did it

- Brigalow's own code signed the files, with a key and certificate made for the test. [The test](../../../crates/brigalow-crypto/tests/authenticode.rs) writes them out when `BRIGALOW_WRITE_MODULE` is set to a folder.
- A clean Windows computer from GitHub was told to trust that certificate. Then it loaded the module.

## Not tested

- A module signed by our real site on Windows. The site uses the same code with a different key.
- Formatting files with Group Policy's setting. We used `-ExecutionPolicy AllSigned` for each run.

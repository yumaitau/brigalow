# Refusing one signed file: evidence

Tested on 26 December 2026 on real Windows Server 2025 (build 26100), with Windows PowerShell 5.1 and PowerShell 7. GitHub runs [the test](../../../scripts/windows/test_block_list.ps1) again on every change. It uses the lists Brigalow makes, with a signed script and a signed program made for the test.

| | Before | A list with only the program | A list with the script too | After taking it away |
|---|---|---|---|---|
| The program on the list | Runs | **Doesn't run** | **Doesn't run** | Runs |
| The script on the list | Full freedom | Full freedom | **Runs, but restricted** | Full freedom |
| Another signed program | Runs | Runs | Runs | Runs |
| Another signed script | Full freedom | Full freedom | Full freedom | Full freedom |
| What's typed into PowerShell | Full freedom | Full freedom | **Restricted** | Full freedom |

A fresh copy of the program with another name doesn't run either. "Restricted" is PowerShell's `ConstrainedLanguage`, and full freedom is `FullLanguage`.

## Why this works

App Control can refuse a file by its fingerprint. For a signed file, Windows leaves the signature out when it works that out. So the value is the same one Brigalow signed, and Brigalow already keeps it for every file. Windows calls it `Hash Authenticode SIP Sha256` for a script. On 26 December we checked that the two are the same.

## Not tested

- **Installers.** They're on the list, and Windows should refuse them, but our test couldn't sign one small enough to use.
- **Sending the list out** with Intune or another tool. We loaded it on the computer itself.
- **AppLocker.** We tried it, and it didn't stop the script or the program on the test computer. We didn't find out why, so we don't offer it.

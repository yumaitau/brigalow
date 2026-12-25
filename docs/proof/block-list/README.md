# Refusing one signed file: evidence

Tested on 26 December 2026 on real Windows Server 2025 (build 26100), with Windows PowerShell 5.1 and PowerShell 7. GitHub runs [the test](../../../scripts/windows/test_block_list.ps1) again on every change. It uses the lists Brigalow makes, with a signed script and a signed program made for the test. Brigalow's own code works out what goes on the list, from the unsigned files.

| | Before | A list with only the program | A list with the script too | After taking it away |
|---|---|---|---|---|
| The program on the list | Runs | **Doesn't run** | **Doesn't run** | Runs |
| The script on the list | Full freedom | Full freedom | **Runs, but restricted** | Full freedom |
| Another signed program | Runs | Runs | Runs | Runs |
| Another signed script | Full freedom | Full freedom | Full freedom | Full freedom |
| What's typed into PowerShell | Full freedom | Full freedom | **Restricted** | Full freedom |

A fresh copy of the program with another name doesn't run either. "Restricted" is PowerShell's `ConstrainedLanguage`, and full freedom is `FullLanguage`.

## Why this works

App Control can refuse a file by its hash. Windows leaves the signature out when it works that out, so it's the same before and after signing. Brigalow keeps it for every file. We checked it in three ways:

- `osslsigncode`, an independent tool, works out the same value for scripts, programs and installers
- the database tests work it out again for every script on a list
- Windows refuses the files, as above.

**Our first version was wrong.** It used the value the signing key signs, which covers the hash and a few other things. The list looked right, but Windows would have ignored it. Our Windows test missed that, because it read the right value from inside each signature instead of asking Brigalow. A reviewer of our own found it before release. The test now asks Brigalow.

## Not tested

- **Installers.** They're on the list, and Windows should refuse them, but our test couldn't sign one small enough to use.
- **Sending the list out** with Intune or another tool. We loaded it on the computer itself.
- **AppLocker.** We tried it, and it didn't stop the script or the program on the test computer. We didn't find out why, so we don't offer it.

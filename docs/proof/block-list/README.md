# Refusing one signed file: evidence

Tested on 26 December 2026 on real Windows Server 2025 (build 26100), with Windows PowerShell 5.1 and PowerShell 7. GitHub runs [the test](../../../scripts/windows/test_block_list.ps1) again on every change. It uses the lists Brigalow makes, with a signed script, program and installer made for the test. Brigalow's own code works out what goes on the list, from the unsigned files.

| | Before | A list with the program and installer | A list with the script too | After taking it away |
|---|---|---|---|---|
| The program on the list | Runs | **Doesn't run** | **Doesn't run** | Runs |
| The installer on the list | Installs | **Refused** | **Refused** | Installs |
| The script on the list | Full freedom | Full freedom | **Runs, but restricted** | Full freedom |
| Another signed program | Runs | Runs | Runs | Runs |
| Another signed installer | Installs | Installs | Installs | Installs |
| Another signed script | Full freedom | Full freedom | Full freedom | Full freedom |
| What's typed into PowerShell | Full freedom | Full freedom | **Restricted** | Full freedom |

A fresh copy with another name is refused too. Windows Installer's own code for the refusal is 1625, which means that policy forbids it. Nothing was installed. "Restricted" is PowerShell's `ConstrainedLanguage`, and full freedom is `FullLanguage`.

This is what someone sees when they open a program or an installer that's on the list:

![Windows says the organization used App Control for Business to block this app](program-refused.png)

![Windows Installer says the system administrator has set policies to prevent this installation](installer-refused.png)

And this is the list being loaded, with the commands from SOP 4:

![The four commands. The last one says Operation Successful, and waits for Enter](load-list.png)

## Why this works

App Control can refuse a file by its hash. Windows leaves the signature out when it works that out, so it's the same before and after signing. Brigalow keeps it for every file. We checked it in three ways:

- `osslsigncode`, an independent tool, works out the same value for scripts, programs and installers
- the database tests work it out again for every script on a list
- Windows refuses the files, as above.

**Our first version was wrong.** It used the value the signing key signs, which covers the hash and a few other things. The list looked right, but Windows would have ignored it. Our Windows test missed that, because it read the right value from inside each signature instead of asking Brigalow. A reviewer of our own found it before release. The test now asks Brigalow.

## On the test site

The same morning we stopped a signed file on our test site in Azure Australia East. We'd uploaded one harmless script twice, under two names.

| What we did | What happened |
|---|---|
| Stopped the first one without a reason | Refused |
| Stopped it with a reason | Both copies were blocked. Neither the signed file nor the original could be downloaded |
| Uploaded the same script again, under another name | Blocked, with the reason |
| Downloaded the block list | It named both copies and nothing else. The hash was the one `osslsigncode` works out from the signed copy we'd downloaded earlier |

![The file that was stopped, and why](stopped.png)

![Both copies are now blocked](blocked.png)

![The same file isn't signed again](again.png)

We didn't load this list on a Windows computer. The Windows test above uses the same code with its own files.

## Not tested

- **Sending the list out** with Intune or another tool. We loaded it on the computer itself.
- **AppLocker.** We tried it, and it didn't stop the script or the program on the test computer. We didn't find out why, so we don't offer it.

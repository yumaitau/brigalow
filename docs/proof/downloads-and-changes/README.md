# Downloading, saving and changing signed files

On 24 December 2026 we took signed scripts, a program and an installer, and did the things people do with them: downloaded them in Microsoft Edge, unzipped them, saved them in editors, put them in Git and changed them. The computer ran Windows 11 Enterprise 25H2 (build 26200.10251), and the person was an ordinary user. It has since been deleted. `results.json` has every result.

- **No script whose code had changed would run** with `AllSigned` set by Group Policy, in Windows PowerShell or PowerShell 7.6.
- **Saving a signed script can break it, even with nothing changed.** It depends on the script's line endings.
- **Edge holds back signed files** until you say to keep them.

## Saving without changing anything

Every line of a text file ends one of two ways: the Windows way (CRLF), or the Mac and Linux way (LF). Brigalow signs either, and always writes the signature itself with Windows endings, as Windows needs. So a signed script that came from a Mac or Linux has both kinds. Some tools make them all the same, and that breaks the signature.

| What we did | Script with Windows line endings | Script with Mac or Linux line endings |
| --- | --- | --- |
| Opened it in Notepad, saved it | Still valid | **Broken** (`NotSigned`) |
| Opened it in Visual Studio Code, saved it | Still valid | **Broken** (`HashMismatch`, or `NotSigned` for a long script) |
| Opened it in PowerShell ISE, saved it | Still valid | Still valid |
| Added it to Git on Windows, cloned it on Windows | Still valid | **Broken** (`HashMismatch`) |
| Added it to Git on Windows, cloned it with the settings a Mac or Linux uses (`core.autocrlf=false`) | **Broken** (`NotSigned`) | **Broken** (`NotSigned`) |
| Either of those, with the `.gitattributes` lines below | Still valid | Still valid |

![The same signed script. Untouched, it's valid. Saved in Notepad or Visual Studio Code with no changes, it isn't, and Windows refuses to run it](saved-in-editors.png)

Git was set up the way Git for Windows normally is (`core.autocrlf=true`).

**To avoid it:**

Brigalow now points out a script with Mac or Linux line endings when you upload it, on its page, and in its answer to a build pipeline.

1. Save the script with Windows line endings before you upload it. In Visual Studio Code, if it says **LF** at the bottom right, choose it, then **CRLF**. Save it either way, because that also fixes any stray lines.
2. Don't save the signed copy from an editor.
3. If you keep signed files in Git, put these lines in `.gitattributes`:

   ```text
   *.ps1 -text
   *.psm1 -text
   *.psd1 -text
   ```

### Giving a pipeline Windows line endings

Git on Linux hands over scripts with Linux line endings. We tried two settings for a repository of **originals**, with eight kinds of script, added with `core.autocrlf` on and off, and cloned the way Linux does:

| In `.gitattributes` | What happened |
| --- | --- |
| `*.ps1 text=auto eol=crlf` | All arrived with Windows line endings, except a UTF-16 script with Linux ones, which wasn't changed |
| `*.ps1 text eol=crlf` | **Both UTF-16 scripts were damaged.** The other six arrived with Windows line endings |

So use `text=auto`. Signed copies still need the `-text` lines above.

## Changing a script

| What we changed | Windows says | Did it run? |
| --- | --- | --- |
| Its name | `Valid` | Yes |
| One space, or one word in a comment | `HashMismatch` | No |
| Added code above the signature | `HashMismatch` | No |
| Added code, or a blank line, below the signature | `NotSigned` | No |
| Moved the signature to another script | `HashMismatch` | No |
| Changed one character of the signature | `UnknownError` | No |
| Deleted the signature | `NotSigned` | No |
| Added a UTF-8 mark (BOM) to a plain script | `HashMismatch` | No |
| Removed the UTF-8 mark from a script with an é in it | `HashMismatch` | Not in Windows PowerShell. PowerShell 7.6 ran it, because it reads the same text either way |

So `NotSigned` doesn't always mean that someone picked up the original. It can be the signed copy with its line endings changed.

## Changing a program or installer

| What we changed | Windows says |
| --- | --- |
| One letter in the program, or in the installer | `HashMismatch` |
| Data added to the end of the program | `NotSigned` |
| Data added to the end of the installer | `HashMismatch` |
| Data added **inside the program's signature** | **`Valid`** |

The last one is an [old weakness in Windows](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2014/2915720), not in the signature. The added data can't change what the program's own code does, but the program could be written to read it. Windows has a setting that closes the gap. With it on, Windows said `NotSigned`, and everything Brigalow had signed was still `Valid`:

```powershell
foreach ($k in 'HKLM:\Software\Microsoft\Cryptography\Wintrust\Config',
               'HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config') {
    if (!(Test-Path $k)) { New-Item $k -Force | Out-Null }
    New-ItemProperty $k EnableCertPaddingCheck -Value 1 -PropertyType DWord -Force | Out-Null
}
```

Microsoft says to restart afterwards. It can make other makers' programs look unsigned, so try it on a few computers first.

These are Windows' answers about the signature. App Control decides what runs, and we [tested that separately](../windows-11/README.md). We didn't try the last change with App Control on.

## Downloading in Edge

| File | What Edge did | How to keep it |
| --- | --- | --- |
| Script, signed or not | "could harm your device" | **Keep** |
| Signed program or installer | "isn't commonly downloaded" | Point at it, then choose the three dots, **Keep**, the arrow beside **Delete**, and **Keep anyway**. Edge names the publisher on the way |
| Zip with signed files in it | Saved it | |

![Edge asks before it keeps a script](edge-keep-script.png)

![Edge asks twice before it keeps a program, and names its publisher](edge-program-keep-anyway.png)

We downloaded the files from a temporary address with the same headers that Brigalow sends, not from Brigalow itself. Edge's opinion of a program depends partly on the address, so yours may differ.

**An Edge policy stops the question for scripts from an address you choose:** *Disable download file type extension-based warnings for specified file types on domains*. It worked in our test. The one for programs, *Configure the list of domains for which Microsoft Defender SmartScreen won't trigger warnings*, did nothing. Microsoft says it needs a computer that's managed or joined to a domain, and ours wasn't.

## Using a downloaded file

Every file kept its signature, and Windows marked each one as downloaded.

| File, still marked | What happened |
| --- | --- |
| Signed script | Ran, with `AllSigned` and with `RemoteSigned` |
| Unsigned script | Refused, with `AllSigned` and with `RemoteSigned` |
| Unsigned script, once its mark was cleared | Refused with `AllSigned`. **It ran with `RemoteSigned`** |
| Signed program or installer, after **Keep anyway** in Edge | Opened. The installer asked for an administrator |
| Signed program that File Explorer took out of a downloaded zip | Windows stopped it: **Windows protected your PC** |

**Windows doesn't ask twice.** When you choose **Keep anyway**, Edge adds a note to the file, and Windows then lets it open. A marked file without that note is stopped. That's why clearing the mark before you share a program still matters.

File Explorer marks what it takes out of a downloaded zip. PowerShell's `Expand-Archive` doesn't.

**`RemoteSigned` isn't enough.** Anyone can clear the mark, and then an unsigned script runs. Use `AllSigned`.

## Not tested

- Other browsers, email and Teams
- Other editors, and add-ons that tidy up code
- Edge's policy for programs, on a managed computer
- Office files. We [tested those](../office-macros/README.md) in Office 2024

## How we made the files

The program, the installer and two scripts were signed by the Azure test site with its HSM key. Both scripts have Mac and Linux line endings, and broke in Notepad and Visual Studio Code. The other scripts were signed with Brigalow's own code and a throwaway certificate. Tools: Edge 159.0.4402.78, Notepad 11.2605.34.0, Visual Studio Code 1.151.1, Git for Windows 2.56.1, Windows PowerShell 5.1.26100.10248 and PowerShell 7.6.11.

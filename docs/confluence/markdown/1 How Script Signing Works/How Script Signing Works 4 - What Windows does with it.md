# How Script Signing Works 4 - What Windows does with it

When someone runs a script, Windows works out the fingerprint again and compares it with the one in the signature. Then it asks whether this computer trusts the certificate.

![What Windows checks before it runs a signed script](images/sign-check.png)

*Figure 1. What Windows checks before it runs a signed script*

You can ask Windows for the answer yourself:

``` powershell
Get-AuthenticodeSignature ".\Get-Total.ps1"
```

| Status | What it means | What to do |
|----|----|----|
| `Valid` | Nothing has changed, and this computer trusts the certificate | Run it |
| `HashMismatch` | Something changed after it was signed | Download the signed copy again |
| `NotSigned` | Windows can’t find a signature. It’s probably the original, or a signed copy that was changed or saved again | Download the signed copy, and don’t save it from an editor |
| `UnknownError` | Usually, this computer doesn’t trust the certificate yet. It can also mean the certificate has expired | Ask your IT team |
| `NotTrusted` | Your organisation has stopped trusting the certificate | Don’t run it. Ask your IT team |

This is a signed script on Windows 11:

![Windows says a signed script is valid, and runs it](images/group-policy-check-and-run.png)

*Figure 2. Windows says a signed script is valid, and runs it*

## 4.1 What happened when we tried it

We signed scripts with Brigalow in Azure, then ran them on a Windows server set to run only signed scripts.

| Script | Before the computer trusted our certificate | After |
|----|----|----|
| Signed | Refused (`UnknownError`) | **Ran** (`Valid`) |
| Signed, then altered | Refused (`HashMismatch`) | Refused (`HashMismatch`) |
| Not signed | Refused (`NotSigned`) | Refused (`NotSigned`) |

Later we tried it on five Windows Server 2025 computers in one network, with Group Policy telling them to run only signed scripts. The signed ones ran, and the unsigned and altered ones didn’t.

![Windows runs the signed script and refuses the unsigned one, even with Bypass](images/windows-lab-scripts-user.png)

*Figure 3. Windows runs the signed script and refuses the unsigned one, even with Bypass*

A signature lets a script run, but it doesn’t give anyone extra rights. When someone who wasn’t an administrator ran our signed script, Windows still wouldn’t let them restart the service.

## 4.2 Windows doesn’t check programs by itself

This surprises people. Windows shows who signed a program, but it doesn’t stop one that’s unsigned, or one that changed after it was signed. **App Control for Business does,** once your IT team turns it on. This is what we saw:

| Program              | Without App Control | With App Control |
|----------------------|---------------------|------------------|
| Signed               | Runs                | Runs             |
| Not signed           | **Runs**            | Blocked          |
| Signed, then altered | **Runs**            | Blocked          |

![App Control stops an unsigned program](images/windows-lab-app-control-stops-unsigned.png)

*Figure 4. App Control stops an unsigned program*

With App Control on, an administrator could install a signed installer. Unsigned and altered ones were refused.

![Windows names the publisher and the installer before an administrator installs it](images/windows-lab-installer-prompt.png)

*Figure 5. Windows names the publisher and the installer before an administrator installs it*

To see who signed a program or installer, right-click it, choose **Properties**, then **Digital Signatures**.

![The signed program names its publisher](images/windows-lab-digital-signatures.png)

*Figure 6. The signed program names its publisher*

## 4.3 The download mark

Windows marks every file that someone downloads, signed or not, and the mark goes with the file to a shared folder. Until someone clears it, Windows can stop a program or ask before it runs, and Office opens files in Protected View. Signed scripts run with the mark on. So clear it before you share a signed program, installer or Office file. The *User Guide* shows how, in guide 9.

## 4.4 Things that break a signature by accident

- Editing the script, even to fix a typing mistake in a comment
- Saving it in Notepad or Visual Studio Code, even with nothing changed, if it has Mac or Linux line endings
- Copying the text into a new file, in some cases
- Tools that tidy code or change line endings
- Git, unless it’s been set up to leave signed scripts alone

Brigalow tells people when they upload a script with Mac or Linux line endings. The *User Guide* shows how to fix one, in guide 2, and how to set up Git, in guide 6.

To change a signed file, change the original and get it signed again. In an Office file, only a change to the macros or forms breaks the signature.

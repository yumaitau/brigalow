# The short version

Think of a wax seal on a letter. The seal doesn't change what the letter says. It shows who sent it, and it breaks if anyone opens the letter on the way.

A signature on a script does the same two jobs:

- **It shows who approved the script.** For Brigalow, that's your organisation.
- **It shows whether anything has changed since.** One extra space is enough to break it.

Your Windows computers can be set to run only scripts with your organisation's seal. Anything else is refused.

Brigalow is the office that holds the seal. It won't use it until a script has been checked, and nobody can take the seal home.

It can seal Office macros, programs and installers too, if you turn those on. This document starts with scripts, then says what's different about the others.

::: say
"We put a digital seal on every script we've checked. Our computers only run scripts with the seal. If anyone changes a script afterwards, the seal breaks and it won't run."
:::

## Three things a signature doesn't do

These are the most common misunderstandings. Being clear about them early will save you trouble later.

| People often think | What's true |
|---|---|
| "Signed means it's safe" | It means your organisation accepted this exact file. A person or a check can still miss something |
| "Signed means it's secret" | Anyone who has a signed file can still open it. Signing isn't encryption |
| "Signing stops bad files" | Signing only marks the good ones. **Windows** stops the others, once you turn that on. Part 7 covers how |

# What's inside a signature

A signed script is the original script with a block of text added to the end. PowerShell ignores that block when it runs the script, because every line starts with `#`.

![What's inside a signed script](diagrams/sign-parts.png)

| Part | What it is | What it proves |
|---|---|---|
| **Fingerprint** | A number worked out from every character in the script, using a method called SHA-256. Two different scripts won't have the same one | Nothing has changed |
| **Certificate** | Your organisation's name, and the name of the authority that vouches for it | Who signed it |
| **Signature** | The fingerprint, locked with a private key that only your organisation can use | Nobody else could have made it |
| **Timestamp** | An independent service's statement of when it was signed. This part is optional | It was signed before the certificate expired |

## Private and public keys

Signing uses two keys that belong together.

- The **private key** makes signatures. It's the seal itself, so it has to be protected. In Brigalow it lives in a hardware security module (HSM), which is a device built so keys can be used but never copied out.
- The **public key** checks signatures. It can't make them, so it's safe to share. It travels inside the certificate, in every signed file.

That's why a computer can check a signature without being able to forge one, and without contacting Brigalow.

## Office files are different

A macro is a small program inside a Word, Excel or PowerPoint file. Brigalow can sign those too, if you turn it on.

A script is one piece of text, so its signature covers all of it. An Office file has many parts, and Microsoft designed its macro signature to cover only the macros and forms.

![What happens to each part of an Office file](diagrams/macro-parts.png)

::: say
"The seal is on the macros, not on the whole workbook. It says we've read the code. It says nothing about the numbers in the cells."
:::

## Programs and installers

A program ends in `.exe`, or in `.dll` or `.ocx` if it's a part that other programs use. An installer ends in `.msi`. Brigalow can sign all of them, if you turn it on.

The signature covers the whole file, as it does for a script. Two things are different:

- **Signing an installer doesn't sign the programs inside it.** Each file needs its own signature. Sign the program first, build the installer with the signed copy, then sign the installer.
- **An installer's signature carries the file's name.** Windows shows that name to the administrator who installs it.

::: say
"The seal on the box covers the box. Each thing inside needs its own seal."
:::

# How Brigalow makes one

## First, the script has to earn it

Brigalow doesn't sign whatever it's given. Every script goes through the same checks.

![A script's journey, and who does what](diagrams/journey.png)

1. **Someone uploads the script.** Brigalow stores it exactly as it was sent.
2. **The checks run.** A malware scanner reads it, a set of rules reads the code, then it runs in a sealed, throwaway computer with no network. That usually takes a few minutes.
3. **The result decides what happens next.**

| Result | What Brigalow does | Example |
|---|---|---|
| Harmless | Waits for a reviewer at a new site. You can choose to have these signed straight away | A script that lists large files |
| Risky | Waits for a reviewer, who can't be whoever sent it | A script that restarts a service |
| Dangerous | Blocks it. Nobody can override that | A script that downloads code and runs it |

Restarting a service isn't wrong. It just means a person should look first.

**Office macros, programs and installers always wait for a reviewer.** Brigalow scans the file and points out risks, but it can't run these to see what they do. Dangerous ones are still blocked.

Reviewers can read all of a macro's code, but nobody can read a finished program that way. So the uploader has to say where a program came from, and the reviewer checks that. For an installer, the reviewer can also read every command it runs, and what it installs and changes.

## Then, it's signed

![How a signature is made](diagrams/sign-make.png)

1. Brigalow works out the file's fingerprint.
2. It sends **only the fingerprint** to the HSM. The file itself never goes there.
3. The HSM signs the fingerprint with the private key and sends back the signature.
4. If timestamps are turned on, a separate service confirms the time.
5. Brigalow adds the signature to a copy of the file, then checks the result before anyone can download it.

The person's original isn't touched. They download a signed copy and use that.

**Office files have one more step.** Office can keep a macro twice: as the code people read, and as a compiled copy that computers run. If the two differed, a reviewer could approve one thing and the computer could run another. Brigalow removes the compiled copy and signs the code the reviewer saw.

# What Windows does with it

When someone runs a script, Windows works out the fingerprint again and compares it with the one in the signature. Then it asks whether this computer trusts the certificate.

![What Windows checks before it runs a signed script](diagrams/sign-check.png)

You can ask Windows for the answer yourself:

```powershell
Get-AuthenticodeSignature ".\Get-Total.ps1"
```

| Status | What it means | What to do |
|---|---|---|
| `Valid` | Nothing has changed, and this computer trusts the certificate | Run it |
| `HashMismatch` | Something changed after it was signed | Download the signed copy again |
| `NotSigned` | Windows can't find a signature. It's probably the original, or a signed copy that was changed or saved again | Download the signed copy, and don't save it from an editor |
| `UnknownError` | Usually, this computer doesn't trust the certificate yet. It can also mean the certificate has expired | Ask your IT team |
| `NotTrusted` | Your organisation has stopped trusting the certificate | Don't run it. Ask your IT team |

This is a signed script on Windows 11:

![Windows says a signed script is valid, and runs it](../proof/group-policy/check-and-run.png)

## What happened when we tried it

We signed scripts with Brigalow in Azure, then ran them on a Windows server set to run only signed scripts.

| Script | Before the computer trusted our certificate | After |
|---|---|---|
| Signed | Refused (`UnknownError`) | **Ran** (`Valid`) |
| Signed, then altered | Refused (`HashMismatch`) | Refused (`HashMismatch`) |
| Not signed | Refused (`NotSigned`) | Refused (`NotSigned`) |

Later we tried it on five Windows Server 2025 computers in one network, with Group Policy telling them to run only signed scripts. The signed ones ran, and the unsigned and altered ones didn't.

![Windows runs the signed script and refuses the unsigned one, even with Bypass](../proof/windows-lab/scripts-user.png)

A signature lets a script run, but it doesn't give anyone extra rights. When someone who wasn't an administrator ran our signed script, Windows still wouldn't let them restart the service.

## Windows doesn't check programs by itself

This surprises people. Windows shows who signed a program, but it doesn't stop one that's unsigned, or one that changed after it was signed. **App Control for Business does,** once your IT team turns it on. This is what we saw:

| Program | Without App Control | With App Control |
|---|---|---|
| Signed | Runs | Runs |
| Not signed | **Runs** | Blocked |
| Signed, then altered | **Runs** | Blocked |

![App Control stops an unsigned program](../proof/windows-lab/app-control-stops-unsigned.png)

With App Control on, an administrator could install a signed installer. Unsigned and altered ones were refused.

![Windows names the publisher and the installer before an administrator installs it](../proof/windows-lab/installer-prompt.png)

To see who signed a program or installer, right-click it, choose **Properties**, then **Digital Signatures**.

![The signed program names its publisher](../proof/windows-lab/digital-signatures.png){.part width=7cm}

## The download mark

Windows marks every file that someone downloads, signed or not, and the mark goes with the file to a shared folder. Until someone clears it, Windows can stop a program or ask before it runs, and Office opens files in Protected View. Signed scripts run with the mark on. So clear it before you share a signed program, installer or Office file. The *User Guide* shows how, in guide 9.

## Things that break a signature by accident

- Editing the script, even to fix a typing mistake in a comment
- Saving it in Notepad or Visual Studio Code, even with nothing changed, if it has Mac or Linux line endings
- Copying the text into a new file, in some cases
- Tools that tidy code or change line endings
- Git, unless it's been set up to leave signed scripts alone

Brigalow tells people when they upload a script with Mac or Linux line endings. The *User Guide* shows how to fix one, in guide 2, and how to set up Git, in guide 6.

To change a signed file, change the original and get it signed again. In an Office file, only a change to the macros or forms breaks the signature.

# Why computers trust it

A certificate is only as good as whoever vouches for it. A computer checks that by following a short chain.

![Why a computer trusts the signature](diagrams/sign-trust.png)

Your IT team puts two public certificates on every computer, once:

| Certificate | Where it goes | What it does |
|---|---|---|
| **Root** | Trusted Root Certification Authorities | Tells Windows that your certificate authority is genuine |
| **Script signing** | Trusted Publishers | Tells Windows to run this publisher's scripts, and Office to run its macros, without asking |

Both are public, so sending them out doesn't put anything at risk. The private key never leaves the HSM.

If you use App Control, its policy also needs a rule that names your certificate.

::: warning
Only your own computers trust these signatures. At another organisation, a script you send shows as `UnknownError`, and Windows says a program's publisher is unknown, unless they choose to trust your certificate. That's normal for a private certificate authority.
:::

# When certificates expire

Certificates last for a set time, often a year. What happens to files you've already signed depends on whether they have a timestamp.

![What a timestamp changes](diagrams/sign-expiry.png)

Without a timestamp, every signature stops being valid on the day the certificate expires, and each file has to be signed again. With one, they keep working.

We recommend timestamps for files you'll keep using. There's one thing to weigh up: the timestamp service is outside your organisation, and possibly outside Australia. It receives a fingerprint of the signature, never the file.

# Making Windows insist on it

Signing on its own doesn't stop anything. Windows has two settings that do, and they're strongest together.

| | `AllSigned` | App Control for Business |
|---|---|---|
| **What it is** | A PowerShell setting | A Windows security feature |
| **What it stops** | Running an unsigned script by mistake. It does nothing about programs | Unapproved programs and installers, and unapproved scripts doing powerful things |
| **Can someone get around it?** | Yes, on purpose | Much harder. That's what it's for |
| **How hard is it to set up?** | Easy | Needs planning and a trial period |

We tested both on Windows Server 2025, with `AllSigned` set by Group Policy:

| | `AllSigned` only | `AllSigned` and App Control |
|---|---|---|
| Signed script | Runs normally | Runs normally |
| Unsigned or altered script | Refused | Refused |
| Unsigned script, with `-ExecutionPolicy Bypass` on the command line | Refused | Refused |
| Unsigned script, with its text piped into PowerShell | **Runs normally** | Runs, but with its powers taken away |
| Unsigned or altered program | **Runs** | Blocked |

**Set `AllSigned` with Group Policy, not on each computer.** When it's set on the computer itself, `-ExecutionPolicy Bypass` is enough to get past it. Group Policy closes that gap. Piping the text in works either way, and that's why you need App Control too.

**PowerShell 7 has its own setting.** It ignores the one for Windows PowerShell, so it needs setting as well. With that done, PowerShell 7.6 gave the same results. PowerShell 7.7.1 refused signed scripts too for ordinary users, which looks like a fault, so use 7.6.

We got the same results on Windows 11. We haven't tested App Control sent out by Group Policy or Intune.

Microsoft calls `AllSigned` a way to prevent mistakes, not a security boundary. Use it for good habits, and App Control for protection. The *Administrator Guide* covers rolling them out.

Neither one controls Office macros. Office has its own setting, which runs only macros signed by a publisher you trust. Guide 10 in the *Administrator Guide* covers it.

# A real script, checked step by step

This is one of the scripts Brigalow signed in Azure. It's in the public repository, in `docs/proof/azure-australia-east`, so you can repeat this yourself.

**The script** adds up some numbers:

```powershell
param([string]$Name = "team")
$total = 1..10 | Measure-Object -Sum
Write-Output "Hello $Name, the total is $($total.Sum)"
```

**What Brigalow decided:** nothing risky found, so it was signed automatically. That took about a minute from upload. A new site sends every script to a reviewer until you choose otherwise.

**What was added:** a block that starts like this and runs for about 60 lines.

```text
# SIG # Begin signature block
# MIIL2QYJKoZIhvcNAQcCoIILyjCCC8YCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
```

**Checking it.** This uses `osslsigncode`, an independent tool that has nothing to do with Brigalow:

```bash
openssl x509 -inform DER -in test-root.der -out /tmp/root.pem
osslsigncode verify -CAfile /tmp/root.pem -in Get-Total.ps1
```

The parts of the answer that matter:

```text
Current message digest    : BD0B0978F31AC2F05C91407BCA5CAEE0D38E2D19...
Calculated message digest : BD0B0978F31AC2F05C91407BCA5CAEE0D38E2D19...

Subject: CN=Yuma IT Script Signing (test),O=Yuma IT
Issuer : CN=Yuma IT Brigalow Test Root,O=Yuma IT

Signature verification: ok
```

That's the test certificate we used. On your site, it has your organisation's name.

| Line | What it tells you |
|---|---|
| **Current** and **Calculated** match | The script hasn't changed since it was signed |
| **Subject** | Who signed it |
| **Issuer** | Who vouches for them |
| **Signature verification: ok** | The signature is genuine, and leads back to that authority |

**Try breaking it.** Change one letter in the script and run the check again. The two digests no longer match, and it fails.

# How to explain it

Choose the version that fits your listener.

## In 30 seconds, to anyone

::: say
"We put a digital seal on every script we've checked. Our computers only run scripts with the seal. If anyone changes a script afterwards, the seal breaks and it won't run."
:::

## In two minutes, to a manager

::: say
"Scripts are small programs our IT people write to get work done. They're powerful, so attackers like them too. Today a computer can't tell our scripts from an attacker's.

With Brigalow, each script is checked for malware, read by a set of rules and tried out in a sealed computer. Then a second person, who can't be the one who sent it, reads it. If we choose to, we can let the harmless ones through without that. Dangerous ones are blocked, and nobody can wave them through.

Approved scripts get a digital seal. The key that makes the seal is locked in special hardware in Australia, and can't be copied. Everything is written to a log. Our security team gets its own copy, so a change to the log would show.

It can do the same for Office macros, programs and installers. A person always decides on those."
:::

## In five minutes, to a developer

Cover these points in order:

1. **What changes for you.** Write scripts as you do now. When one's finished, upload it and download the signed copy. Usually that takes a few minutes.
2. **What goes straight through.** Scripts that only read, calculate or print.
3. **What needs a reviewer.** Anything that changes something, uses the network, starts a program or calls .NET directly.
4. **What gets blocked.** Encoded commands, download-and-run, turning off Defender, and similar. The page shows the line and how to fix it.
5. **What breaks a signature.** Any edit at all. Keep your original, change that, and upload it again.
6. **What not to put in a script.** Passwords. Reviewers and auditors can read what you upload.
7. **Office macros,** if you've turned them on. Upload the file the same way. A person always reads the code first.
8. **Programs and installers,** if you've turned them on. Say where the file came from, with a link to the build. Get a program signed before you put it in an installer. A person always decides.

## To a security assessor

- Keys are RSA 3072-bit, made in Azure Key Vault Premium's HSM and marked non-exportable. Brigalow's own identity can read and sign with them, and nothing else.
- Scripts, programs and installers get standard Microsoft Authenticode signatures, with SHA-256 unless the policy asks for SHA-384 or SHA-512. Windows and `osslsigncode` both verify them. An installer's signature also covers the names, sizes and times of the parts inside it.
- Office macros get Microsoft's newest macro signature, called V3. Office 2024 accepts them, with its strictest macro settings on.
- Nobody can approve their own upload. People who manage keys can't upload or approve.
- A missing or incomplete check never leads to a signature.
- The audit log is add-only and each entry is chained to the one before. It's also sent to your SIEM.
- Brigalow isn't certified under any scheme. The *Security* document lists what's been tested and the risks that remain. *Test Evidence* has the results.

# Questions people ask

**Can an administrator get a bad file signed?**
Not with one account. Administrators can't override a block, and nobody can approve their own upload. Two people working together, or one person with two accounts, could get a risky file approved. The audit log would name both accounts. Anyone with full control of the Azure subscription could change Brigalow itself, so limit who has that.

**What if we sign something we shouldn't have?**
The signed copy keeps working, because computers check signatures without contacting Brigalow. Tell your security team straight away. They can remove it from the places it was shared, block it with App Control or, as a last resort, stop trusting the certificate. The last option affects everything signed with it.

**What if Brigalow is down?**
Files that are already signed keep working. You can't sign new ones until it's back.

**Could someone steal the key?**
It can't be copied out of the HSM. Someone who took over Brigalow's server could ask the HSM to sign things until they were stopped, which is why every signature is logged.

**Why not let everyone sign their own scripts on their own computer?**
Then the key is on everyone's computer, where it can be copied. Nobody has checked the scripts, and there's no record of what was signed.

**Do our files leave Australia?**
No. If you turn on timestamps or Azure Artifact Signing, those services receive fingerprints only.

**Does this cover Office macros?**
Yes, if you turn it on. People upload Word, Excel and PowerPoint files the same way as scripts, and a person reads every macro before it's signed.

Signed macros ran in Excel, Word and PowerPoint 2024 with Office's strictest settings. Unsigned and altered ones didn't. Excel in Microsoft 365 Apps gave the same results. We haven't finished testing Word and PowerPoint there, or tested older versions, so test yours first. Office needs updates from about March 2021 or later.

**Does this cover programs and installers?**
Yes, if you turn it on. It takes `.exe`, `.dll`, `.ocx` and `.msi` files up to 50 MB, and a person decides on every one. It doesn't sign Windows drivers, or files someone else has already signed. Without App Control, Windows still runs unsigned programs.

**Can we use a certificate from a public authority instead?**
Brigalow signs with the certificate you give its key. For files that you only use on your own computers, your own authority is simpler, and you control it.

# Words you'll hear

| Word | Meaning |
|---|---|
| **AllSigned** | A PowerShell setting that refuses scripts without a trusted signature |
| **App Control for Business** | A Windows feature that controls which programs and scripts can run. It used to be called Windows Defender Application Control (WDAC) |
| **Authenticode** | Microsoft's standard for signatures on programs and scripts |
| **Certificate** | A file that says who a public key belongs to, and who vouches for that |
| **Certificate authority (CA)** | Whoever issues certificates. Many organisations run their own |
| **Download mark** | A note Windows keeps with a downloaded file, so it can be more careful with it. Microsoft calls it the Mark of the Web |
| **Fingerprint, hash, digest** | Three words for the number worked out from a file's contents |
| **Group Policy** | How an IT team sends the same settings to many Windows computers |
| **HSM** | Hardware security module. It uses keys without ever giving them out |
| **Installer** | A file that puts a program on a computer. Brigalow signs the `.msi` kind |
| **Macro** | A small program inside a Word, Excel or PowerPoint file, written in a language called VBA |
| **Private key** | The half that makes signatures. Kept secret |
| **Public key** | The half that checks signatures. Safe to share |
| **Root certificate** | The top of the chain. A computer that trusts it trusts what it vouches for |
| **Sandbox** | A sealed, throwaway computer where Brigalow tries a script |
| **SHA-256** | The method used to work out the fingerprint |
| **SIEM** | Your security team's system for watching logs, such as Microsoft Sentinel |
| **Timestamp** | Independent proof of when something was signed |
| **V3 signature** | Microsoft's newest kind of signature for macros. Older kinds had a flaw that let someone change a signed macro |

# How Script Signing Works 9 - How to explain it

Choose the version that fits your listener.

## 9.1 In 30 seconds, to anyone

> **Say:** “We put a digital seal on every script we’ve checked. Our computers only run scripts with the seal. If anyone changes a script afterwards, the seal breaks and it won’t run.”

## 9.2 In two minutes, to a manager

> **Say:** “Scripts are small programs our IT people write to get work done. They’re powerful, so attackers like them too. Today a computer can’t tell our scripts from an attacker’s.
>
> With Brigalow, each script is checked for malware, read by a set of rules and tried out in a sealed computer. Then a second person, who can’t be the one who sent it, reads it. If we choose to, we can let the harmless ones through without that. Dangerous ones are blocked, and nobody can wave them through.
>
> Approved scripts get a digital seal. The key that makes the seal is locked in special hardware in Australia, and can’t be copied. Everything is written to a log. Our security team gets its own copy, so a change to the log would show.
>
> It can do the same for Office macros, programs and installers. A person always decides on those.”

## 9.3 In five minutes, to a developer

Cover these points in order:

1.  **What changes for you.** Write scripts as you do now. When one’s finished, upload it and download the signed copy. Usually that takes a few minutes.
2.  **What goes straight through.** Scripts that only read, calculate or print.
3.  **What needs a reviewer.** Anything that changes something, uses the network, starts a program or calls .NET directly.
4.  **What gets blocked.** Encoded commands, download-and-run, turning off Defender, and similar. The page shows the line and how to fix it.
5.  **What breaks a signature.** Any edit at all. Keep your original, change that, and upload it again.
6.  **What not to put in a script.** Passwords. Reviewers and auditors can read what you upload.
7.  **Office macros,** if you’ve turned them on. Upload the file the same way. A person always reads the code first.
8.  **Programs and installers,** if you’ve turned them on. Say where the file came from, with a link to the build. Get a program signed before you put it in an installer. A person always decides.

## 9.4 To a security assessor

- Keys are RSA 3072-bit, made in Azure Key Vault Premium’s HSM and marked non-exportable. Brigalow’s own identity can read and sign with them, and nothing else.
- Scripts, programs and installers get standard Microsoft Authenticode signatures, with SHA-256 unless the policy asks for SHA-384 or SHA-512. Windows and `osslsigncode` both verify them. An installer’s signature also covers the names, sizes and times of the parts inside it.
- Office macros get Microsoft’s newest macro signature, called V3. Office 2024 accepts them, with its strictest macro settings on.
- Nobody can approve their own upload. People who manage keys can’t upload or approve.
- A missing or incomplete check never leads to a signature.
- The audit log is add-only and each entry is chained to the one before. It’s also sent to your SIEM.
- Brigalow isn’t certified under any scheme. The *Security* document lists what’s been tested and the risks that remain. *Test Evidence* has the results.

# How Script Signing Works 2 - What's inside a signature

A signed script is the original script with a block of text added to the end. PowerShell ignores that block when it runs the script, because every line starts with `#`.

![What’s inside a signed script](images/sign-parts.png)

*Figure 1. What’s inside a signed script*

| Part | What it is | What it proves |
|----|----|----|
| **Fingerprint** | A number worked out from every character in the script, using a method called SHA-256. Two different scripts won’t have the same one | Nothing has changed |
| **Certificate** | Your organisation’s name, and the name of the authority that vouches for it | Who signed it |
| **Signature** | The fingerprint, locked with a private key that only your organisation can use | Nobody else could have made it |
| **Timestamp** | An independent service’s statement of when it was signed. This part is optional | It was signed before the certificate expired |

## 2.1 Private and public keys

Signing uses two keys that belong together.

- The **private key** makes signatures. It’s the seal itself, so it has to be protected. In Brigalow it lives in a hardware security module (HSM), which is a device built so keys can be used but never copied out.
- The **public key** checks signatures. It can’t make them, so it’s safe to share. It travels inside the certificate, in every signed file.

That’s why a computer can check a signature without being able to forge one, and without contacting Brigalow.

## 2.2 Office files are different

A macro is a small program inside a Word, Excel or PowerPoint file. Brigalow can sign those too, if you turn it on.

A script is one piece of text, so its signature covers all of it. An Office file has many parts, and Microsoft designed its macro signature to cover only the macros and forms.

![What happens to each part of an Office file](images/macro-parts.png)

*Figure 2. What happens to each part of an Office file*

> **Say:** “The seal is on the macros, not on the whole workbook. It says we’ve read the code. It says nothing about the numbers in the cells.”

## 2.3 Programs and installers

A program ends in `.exe`, or in `.dll` or `.ocx` if it’s a part that other programs use. An installer ends in `.msi`. Brigalow can sign all of them, if you turn it on.

The signature covers the whole file, as it does for a script. Two things are different:

- **Signing an installer doesn’t sign the programs inside it.** Each file needs its own signature. Sign the program first, build the installer with the signed copy, then sign the installer.
- **An installer’s signature carries the file’s name.** Windows shows that name to the administrator who installs it.

> **Say:** “The seal on the box covers the box. Each thing inside needs its own seal.”

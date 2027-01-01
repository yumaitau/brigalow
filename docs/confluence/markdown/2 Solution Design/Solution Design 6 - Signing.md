# Solution Design 6 - Signing

## 6.1 How a script is signed

![How a signature is made](images/sign-make.png)

*Figure 1. How a signature is made*

1.  Brigalow reads the script in the encoding it was saved in, and works out Microsoft’s standard fingerprint for PowerShell.
2.  It creates a signing request that names the policy, key and requester. The decision and its audit entry are saved together before the HSM is contacted.
3.  The HSM signs, and Brigalow checks the answer against the public key.
4.  If the policy asks for a timestamp, Brigalow gets one and checks it. If one service doesn’t answer, it asks the next, if you’ve named more. If it can’t get one, the request fails.
5.  When someone downloads the script, Brigalow rebuilds the signed copy from the stored script and signature, and checks both again.

If the connection drops after the HSM was asked, Brigalow doesn’t try again by itself. It marks the request as failed, and nobody gets a signature. The vault may still have made one, so its log can show a signature that Brigalow doesn’t have.

## 6.2 How an Office file is signed

![What happens to each part of an Office file](images/macro-parts.png)

*Figure 2. What happens to each part of an Office file*

1.  Brigalow reads the macro project and writes a new one from what it read: the code, the project’s settings, and any forms. The compiled copy and any older signature are left out.
2.  It works out the fingerprint of the new project the way Microsoft’s specification describes, with the differences we found in files Office signed.
3.  The HSM signs it, with the same key, policies and timestamp service as scripts.
4.  Brigalow puts the project and its signature back in the document. Everything else in the file keeps its content.

It makes only Microsoft’s newest macro signature, called V3. The older two are weaker: they’re based on MD5, or leave out parts of the project. Office needs an update from about March 2021 or later to accept V3.

> **Good:** **Tested in Excel, Word and PowerPoint 2024 on 24 December 2026.** Office ran signed files of all eight types and refused unsigned or altered ones. A signed workbook’s form was shown and used. When we added a different compiled copy after signing, Office ignored it and ran the signed code. The results are in `docs/proof/office-macros`. Excel in Microsoft 365 Apps also ran signed files and refused the others (`docs/proof/microsoft-365-apps`). We haven’t finished testing Word and PowerPoint there, or tested older or 32-bit versions, so use SOP 19 to test yours.

## 6.3 How a program or installer is signed

1.  Brigalow works out the fingerprint Windows expects, which is Microsoft Authenticode with SHA-256. The policy can ask for SHA-384 or SHA-512 instead.
    - **Programs and libraries (PE files).** It covers the whole file except the checksum and the place for the signature.
    - **Installers (MSI files).** It covers everything stored in the file, along with the names, sizes and times.
2.  The HSM signs it, with the same key, policies and timestamp service as scripts.
3.  Brigalow puts the signature in a copy of the file. A program gets it on the end, and its checksum is worked out again. An installer gets it inside, next to a second item called `MsiDigitalSignatureEx`, which covers the names, sizes and times. Without that one, two files inside an installer could swap names and keep the signature.

An installer’s signature also holds the file’s name. Windows opens a copy of an installer under a made-up name, and shows that to the administrator unless the signature gives the real one.

> **Good:** **Tested on Windows on 24 December 2026.** With App Control on, signed programs and installers ran, and unsigned or altered ones didn’t. **Without App Control, unsigned and altered programs still ran,** because Windows doesn’t check a program’s signature by itself. The results are in `docs/proof/windows-lab`. A separate tool, `osslsigncode`, accepts the signatures too, including on the real 7-Zip installer. We saw the same on Windows 11.

## 6.4 Keys

![The life of a signing key](images/key-life.png)

*Figure 3. The life of a signing key*

| Where keys can live | Used for | Status |
|----|----|----|
| Azure Key Vault Premium | The script portal on Azure | Tested on Azure |
| Azure Artifact Signing | Optional. Certificates managed by Microsoft | Tested on Azure |
| Your own HSM, through PKCS#11 | Running Brigalow yourself | Tested with SoftHSM2, not with vendor hardware |
| Software keys | Development only. Production mode refuses them | Tested |

Each key has one purpose: the portal, releases, tests or provenance. A key can’t be used for another.

## 6.5 Policies and approvals

| Rule            | Detail                                         |
|-----------------|------------------------------------------------|
| Who may approve | Named people, or anyone with the Approver role |
| How many        | Up to 32. One rejection ends it                |
| How long        | Up to 7 days                                   |
| Who can’t       | The requester, and key custodians              |

## 6.6 Signing other files

Build systems can send a file’s fingerprint instead of the file, using the `brig` tool, a GitHub Action or the PKCS#11 module. Brigalow checks who’s asking and whether policy allows it, then signs. **It doesn’t see or scan the file.** These requests use separate keys, so they can’t produce the signature that portal files get.

This is also how to sign a program bigger than 50 MB, using `signtool`, `osslsigncode` or `jsign` with the PKCS#11 module.

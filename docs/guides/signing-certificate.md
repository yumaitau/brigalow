# Get a signing certificate

For whoever sets Brigalow up, and has to find out where the certificate comes from. Allow an hour of your own time. Your certificate authority may need days.

## How it works

**You don't buy a certificate file and upload it.** It goes the other way round:

1. **A secret key is made in your key vault or HSM.** It never leaves, so nobody can copy it. On Azure, the setup tool makes it.
2. **Brigalow makes a certificate request.** It's a small text file that says "this is my key, and this is my organisation's name". It isn't secret.
3. **You send the request to a certificate authority.** That's whoever vouches for your organisation. They check who you are, and send back a **code signing certificate**.
4. **You load the certificate into Brigalow** and activate the key.
5. **Your Windows team puts two public certificates on every computer:** the authority's root, and yours. From then on, those computers trust what Brigalow signs.

If somebody offers you a `.pfx` or `.p12` file, you don't need it. It has a secret key in it, and Brigalow only uses keys that were made in the vault.

**Who does what, and how long it takes**

| Step | Who | How long |
| --- | --- | --- |
| Get the authority's root into the settings | Whoever runs the server, with the file from the authority | Minutes, once you have the file |
| Add the key and make the request | A **key custodian** | 5 minutes |
| Issue the certificate | The certificate authority | An hour to a few weeks. **This is the wait to plan for** |
| Load it and activate the key | A key custodian, or two if your site asks for a second person | 5 minutes |
| Put the certificates on every computer | The Windows team | A day or more, because computers have to be on |
| Make the two policies | An **administrator** | 5 minutes |

A key custodian is somebody in the group that gives that role. It's set in your sign-in service, such as Microsoft Entra ID, and not in Brigalow. The Azure guide makes the group. While you wait, you can leave Brigalow and come back: **Keys** shows where you are, and the key's page says who asked for a certificate and when.

**Words you'll meet**

| Word | What it means |
| --- | --- |
| **Certificate authority**, or CA | Whoever issues certificates and vouches for them |
| **Root certificate** | The authority's own certificate. Computers that trust it trust what it issues |
| **Issuing certificate** | Many authorities issue from a second certificate, below the root. It links yours to the root |
| **Publisher** | The name on your certificate. Windows shows it to people |
| **Activate** | From then on, the key can sign. Its certificate can't be changed any more |

## Choose where it comes from

| | Your organisation's own authority | A commercial authority |
| --- | --- | --- |
| **What it is** | A server your IT team runs. In a Windows organisation it's usually Active Directory Certificate Services | A company such as DigiCert or GlobalSign |
| **Who trusts it** | Your own computers | Your computers, and other people's too |
| **Good for** | Scripts, macros and tools you use yourselves | Files that other organisations run |
| **Cost** | Nothing extra | They charge for it, and check that your organisation is real |
| **How long it lasts** | Whatever your rules say | At most 460 days, for any issued since 1 March 2026 |
| **Have we tried it with Brigalow?** | Yes, with Microsoft's on Windows Server and with others of our own | No |

**If your files stay inside your organisation, use your own authority.** Most people should.

**To find out if you have one,** ask the team that looks after Windows, identity or security: *"Do we have a certificate authority that can issue code signing certificates?"* On a computer in your domain, typing `certutil` in a command window also lists it.

**Only trying Brigalow out?** Use the throwaway authority that the setup tool makes. The *Azure Deployment Guide* says what to do. Never use it for real work, because its key is an ordinary file.

**Don't use Azure Artifact Signing for scripts if your computers only run signed ones.** Its certificate changes every day, so Windows asks people about the publisher again and again.

## Give Brigalow the root first

Ask your authority for its **root certificate**. It's a public file. Brigalow has to know it before it accepts a certificate from that authority. Do this before you install, if you can.

On Azure, the file is `root.pem` in your private folder, `$W`:

- **You were sent text that starts with `-----BEGIN CERTIFICATE-----`:** save it as `$W/root.pem`.
- **You were sent something else,** such as a `.cer` file that isn't text: `openssl x509 -inform DER -in root.cer -out "$W/root.pem"`

Put it there before step 4 of the Azure guide. If the site runs already, but has never signed anything, put it there and run `source "$W/app-command"`. **Don't replace the root of a site that's in use:** files it has signed depend on the old one.

On your own servers, add it under `[[trust_anchors]]` in the settings and restart Brigalow.

## What to ask for

Open **Keys** in Brigalow, then the key. Enter the name for the certificate and choose **Create certificate request**. Use a name that people will recognise, such as `CN=Example Department Script Signing, O=Example Department`. Windows shows the first part as the publisher.

Choose **Download the request**, and send the file with these words. The page has them too, with a button to copy them:

```text
Please issue a code signing certificate from the attached request.

- Enhanced key usage: Code Signing (1.3.6.1.5.5.7.3.3)
- Key usage: Digital Signature
- Not a certificate authority
- Keep the name that's in the request
- Valid for a year, or as long as your rules allow

Please send back the certificate, and every issuing certificate above it.
A .cer, .crt or .p7b file is fine. Please don't send a .pfx file.
The private key is in our key vault and stays there.

We also need your root certificate, if we don't have it yet.
```

## If you run Microsoft's certificate authority

For whoever manages Active Directory Certificate Services. We've tried the commands below on Windows Server, with an authority that isn't part of a domain. Templates need a domain, so we haven't tried those steps.

**Once, make a template:**

1. Open **Certification Authority**, right-click **Certificate Templates** and choose **Manage**.
2. Right-click **Code Signing** and choose **Duplicate Template**. Name it, such as `Brigalow Code Signing`. Commands use the name without spaces, `BrigalowCodeSigning`.
3. On **Subject Name**, choose **Supply in the request**. Otherwise the certificate gets the name of whoever sends the request.
4. On **Issuance Requirements**, tick **CA certificate manager approval**, so that somebody looks at every request.
5. On **Security**, give **Enroll** only to the few people who send these requests.
6. Back in **Certification Authority**, right-click **Certificate Templates**, choose **New**, then **Certificate Template to Issue**, and choose yours.

**For each request:**

```bat
certreq -submit -attrib "CertificateTemplate:BrigalowCodeSigning" code-signing-request.csr signing.cer signing-chain.p7b
```

It says that the request is pending, and gives it a number. Approve it under **Pending Requests**, then collect it with that number:

```bat
certreq -f -retrieve 42 signing.cer signing-chain.p7b
```

Send back both files. `signing-chain.p7b` has the certificate and everything above it, so Brigalow only needs that one.

## If you buy one

1. Look for an **organisation-validated (OV) code signing certificate**. Brigalow doesn't need the dearer kind, EV.
2. **Before you pay, ask two things.** Do they accept a certificate request that you made yourself? And do they accept a key in **Azure Key Vault**, as an RSA-HSM key of 3072 bits that can't be exported? Since June 2023, every authority has to make sure that the key is in approved hardware. Some insist on sending a USB token, and that doesn't work with Brigalow.
3. They check your organisation, which can take a while.
4. Send them the request, and load what they send back.

**Give Brigalow their root as well,** even though Windows may have it already. Your computers still need the signing certificate under *Trusted Publishers*, or Windows asks people before it runs a script.

## Load it into Brigalow

1. Open **Keys**, then the key.
2. Under **Certificate files you were sent**, choose every file you got, in any order. Files that end in `.cer`, `.crt`, `.pem`, `.der` and `.p7b` all work. You can also paste the text.
3. Choose **Load certificate**. If something is wrong with it, the page says what, and what to ask your authority for.
4. Check who it's issued to and when it ends. **You can't change it after the next step.** If the name isn't the one you asked for, or it ends soon, the page says so in a yellow box.
5. Choose **Activate key**. If your site asks for a second person, somebody else with the Key custodian role does this step. If a colleague has loaded another certificate since you opened the page, nothing is activated, and you see theirs. Every administrator and key custodian gets an email when a key can sign.
6. Under **For your computers**, download the certificates and give them to your Windows team. The page says where each one goes. The *Administrator Guide*, guide 9, has the steps for Group Policy and Intune.
7. On a new site, an administrator then makes the two signing policies that use the key.

**Put the day it ends in your calendar, two months early.** Brigalow also reminds you.

## Check that it works

1. Upload a harmless script, such as one that says `Get-Date`. If a person reads every script on your site, have a reviewer approve it.
2. Download the signed copy to a Windows computer that has both certificates.
3. In PowerShell, run `Get-AuthenticodeSignature .\Your-Script.ps1`. It should say `Valid`, with your organisation's name.

If it says `UnknownError`, the root isn't on that computer. If it says `Valid` but Windows asks about the publisher when you run it, your certificate isn't under *Trusted Publishers*.

## If something goes wrong

| Brigalow says | Why | What to do |
| --- | --- | --- |
| **None of these is for this key** | The certificate came from somewhere else, or you only loaded the issuer's | Load the one that was issued from this key's request |
| **That's for another key here** | Two keys were started, perhaps by two people | Open the key it names and load it there |
| **It's issued to …, and you asked for …** | The authority used another name, often that of whoever sent the request | Ask them to issue it again and keep the name in the request. In Microsoft's authority, that's **Supply in the request** |
| **It ends in … days** | The authority's rules, or its own certificate ends then | Ask for one that lasts a year |
| **Signed with SHA-1** | The authority was set up long ago | Ask them to issue it again with SHA-256. They may have to change their server first |
| **Has a key of only … bits**, or **has ended** | It's about the authority's own certificate | Ask for one from an issuer that's up to date |
| **That isn't a certificate** | You chose an email or a web page, or part of the text is missing | Choose the file they sent |
| **This certificate isn't for signing code** | The authority used the wrong kind, often the one for websites | Ask them to issue it again from the same request, as code signing |
| **This server doesn't know who issued it** | An issuing certificate is missing, or the server doesn't have the root | Load every file together. If that isn't it, see *Give Brigalow the root first* |
| **That has a private key in it** | You were sent a `.pfx`, or chose the wrong file | Ask for the certificate only |
| **That's the certificate request, not the certificate** | You loaded your own request | Send it to the authority, and load what they send back |
| **Marks something as critical** | Your authority adds something that Brigalow can't check | Ask them to issue it without that |

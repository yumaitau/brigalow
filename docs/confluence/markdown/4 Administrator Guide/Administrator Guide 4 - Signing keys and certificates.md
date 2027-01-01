# Administrator Guide 4 - Signing keys and certificates

![The life of a signing key](images/key-life.png)

*Figure 1. The life of a signing key*

Only a key custodian can move a key from one stage to the next:

| Stage | What it means |
|----|----|
| **Not active yet** | The key exists in the HSM, and Brigalow knows about it. It can’t sign yet |
| **Issuer missing** | A certificate has been loaded, but this server doesn’t know who issued it. Load it again with every other certificate you were sent. If that’s all of them, the server needs your authority’s root first |
| **Ready to activate** | Your authority’s certificate has been loaded and matches the key |
| **Active** | It can sign |
| **Disabled** | It can never sign again, and people can’t download files it signed |
| **Retired** | Closed. Kept so old records still make sense |

![The Keys page. One certificate ends soon, and another renews itself](images/keys.png)

*Figure 2. The Keys page. One certificate ends soon, and another renews itself*

A certificate that has ended or was revoked before anybody activated the key shows **Certificate expired** or **Certificate revoked** instead. The key can’t be activated with it.

Administrators and auditors can open **Keys** too, but can’t change anything there. From 60 days before a certificate ends, a number appears next to **Keys** in the menu. It goes once uploads use a new key.

On a new site, **Set up signing** at the top of **Keys** shows what’s done and what’s next, until files can be signed. The **Overview** names the step that’s stopping you:

![What’s left to do on a new site](images/setup-signing.png)

*Figure 3. What’s left to do on a new site*

## 4.1 What a signing certificate is, and who gives you one

**You don’t buy a certificate file and upload it.** It goes the other way round:

1.  **A secret key is made in your key vault or HSM.** It never leaves, so nobody can copy it. On Azure, the setup tool makes it.
2.  **Brigalow makes a certificate request.** It’s a small text file that says “this is my key, and this is my organisation’s name”. It isn’t secret.
3.  **You send the request to a certificate authority.** That’s whoever vouches for your organisation. They check who you are, and send back a **code signing certificate**.
4.  **You load the certificate into Brigalow** and activate the key.
5.  **Your Windows team puts two public certificates on every computer:** the authority’s root, and yours. From then on, those computers trust what Brigalow signs.

If somebody offers you a `.pfx` or `.p12` file, you don’t need it. It has a secret key in it, and Brigalow only uses keys that were made in the vault.

**Who does what, and how long it takes**

| Step | Who | How long |
|----|----|----|
| Get the authority’s root into the settings | Whoever runs the server, with the file from the authority | Minutes, once you have the file |
| Add the key and make the request | A **key custodian** | 5 minutes |
| Issue the certificate | The certificate authority | An hour to a few weeks. **This is the wait to plan for** |
| Load it and activate the key | A key custodian, or two if your site asks for a second person | 5 minutes |
| Put the certificates on every computer | The Windows team | A day or more, because computers have to be on |
| Make the two policies | An **administrator** | 5 minutes |

A key custodian is somebody in the group that gives that role. It’s set in your sign-in service, such as Microsoft Entra ID, and not in Brigalow. The Azure guide makes the group. While you wait, you can leave Brigalow and come back: **Keys** shows where you are, and the key’s page says who asked for a certificate and when.

**Words you’ll meet**

| Word | What it means |
|----|----|
| **Certificate authority**, or CA | Whoever issues certificates and vouches for them |
| **Root certificate** | The authority’s own certificate. Computers that trust it trust what it issues |
| **Issuing certificate** | Many authorities issue from a second certificate, below the root. It links yours to the root |
| **Publisher** | The name on your certificate. Windows shows it to people |
| **Activate** | From then on, the key can sign. Its certificate can’t be changed any more |

## 4.2 Choose where the certificate comes from

|  | Your organisation’s own authority | A commercial authority |
|----|----|----|
| **What it is** | A server your IT team runs. In a Windows organisation it’s usually Active Directory Certificate Services | A company such as DigiCert or GlobalSign |
| **Who trusts it** | Your own computers | Your computers, and other people’s too |
| **Good for** | Scripts, macros and tools you use yourselves | Files that other organisations run |
| **Cost** | Nothing extra | They charge for it, and check that your organisation is real |
| **How long it lasts** | Whatever your rules say | At most 460 days, for any issued since 1 March 2026 |
| **Have we tried it with Brigalow?** | Yes, with Microsoft’s on Windows Server and with others of our own | No |

**If your files stay inside your organisation, use your own authority.** Most people should.

**To find out if you have one,** ask the team that looks after Windows, identity or security: *“Do we have a certificate authority that can issue code signing certificates?”* On a computer in your domain, typing `certutil` in a command window also lists it.

**Only trying Brigalow out?** Use the throwaway authority that the setup tool makes. The *Azure Deployment Guide* says what to do. Never use it for real work, because its key is an ordinary file.

**Don’t use Azure Artifact Signing for scripts if your computers only run signed ones.** Its certificate changes every day, so Windows asks people about the publisher again and again.

## 4.3 Give Brigalow the root first

Ask your authority for its **root certificate**. It’s a public file. Brigalow has to know it before it accepts a certificate from that authority. Do this before you install, if you can.

On Azure, the file is `root.pem` in your private folder, `$W`:

- **You were sent text that starts with `-----BEGIN CERTIFICATE-----`:** save it as `$W/root.pem`.
- **You were sent something else,** such as a `.cer` file that isn’t text: `openssl x509 -inform DER -in root.cer -out "$W/root.pem"`

Put it there before step 4 of the Azure guide. If the site runs already, but has never signed anything, put it there and run `source "$W/app-command"`. **Don’t replace the root of a site that’s in use:** files it has signed depend on the old one.

On your own servers, add it under `[[trust_anchors]]` in the settings and restart Brigalow.

## 4.4 What to ask your authority for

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

![The request, and what to say](images/certificate-request.png)

*Figure 4. The request, and what to say*

## 4.5 If you run Microsoft’s certificate authority

For whoever manages Active Directory Certificate Services. We’ve tried the commands below on Windows Server, with an authority that isn’t part of a domain. Templates need a domain, so we haven’t tried those steps.

**Once, make a template:**

1.  Open **Certification Authority**, right-click **Certificate Templates** and choose **Manage**.
2.  Right-click **Code Signing** and choose **Duplicate Template**. Name it, such as `Brigalow Code Signing`. Commands use the name without spaces, `BrigalowCodeSigning`.
3.  On **Subject Name**, choose **Supply in the request**. Otherwise the certificate gets the name of whoever sends the request.
4.  On **Issuance Requirements**, tick **CA certificate manager approval**, so that somebody looks at every request.
5.  On **Security**, give **Enroll** only to the few people who send these requests.
6.  Back in **Certification Authority**, right-click **Certificate Templates**, choose **New**, then **Certificate Template to Issue**, and choose yours.

**For each request:**

``` bat
certreq -submit -attrib "CertificateTemplate:BrigalowCodeSigning" code-signing-request.csr signing.cer signing-chain.p7b
```

It says that the request is pending, and gives it a number. Approve it under **Pending Requests**, then collect it with that number:

``` bat
certreq -f -retrieve 42 signing.cer signing-chain.p7b
```

Send back both files. `signing-chain.p7b` has the certificate and everything above it, so Brigalow only needs that one.

## 4.6 If you buy a certificate

1.  Look for an **organisation-validated (OV) code signing certificate**. Brigalow doesn’t need the dearer kind, EV.
2.  **Before you pay, ask two things.** Do they accept a certificate request that you made yourself? And do they accept a key in **Azure Key Vault**, as an RSA-HSM key of 3072 bits that can’t be exported? Since June 2023, every authority has to make sure that the key is in approved hardware. Some insist on sending a USB token, and that doesn’t work with Brigalow.
3.  They check your organisation, which can take a while.
4.  Send them the request, and load what they send back.

**Give Brigalow their root as well,** even though Windows may have it already. Your computers still need the signing certificate under *Trusted Publishers*, or Windows asks people before it runs a script.

## 4.7 If the certificate doesn’t load

| Brigalow says | Why | What to do |
|----|----|----|
| **None of these is for this key** | The certificate came from somewhere else, or you only loaded the issuer’s | Load the one that was issued from this key’s request |
| **That’s for another key here** | Two keys were started, perhaps by two people | Open the key it names and load it there |
| **It’s issued to …, and you asked for …** | The authority used another name, often that of whoever sent the request | Ask them to issue it again and keep the name in the request. In Microsoft’s authority, that’s **Supply in the request** |
| **It ends in … days** | The authority’s rules, or its own certificate ends then | Ask for one that lasts a year |
| **Signed with SHA-1** | The authority was set up long ago | Ask them to issue it again with SHA-256. They may have to change their server first |
| **Has a key of only … bits**, or **has ended** | It’s about the authority’s own certificate | Ask for one from an issuer that’s up to date |
| **That isn’t a certificate** | You chose an email or a web page, or part of the text is missing | Choose the file they sent |
| **This certificate isn’t for signing code** | The authority used the wrong kind, often the one for websites | Ask them to issue it again from the same request, as code signing |
| **This server doesn’t know who issued it** | An issuing certificate is missing, or the server doesn’t have the root | Load every file together. If that isn’t it, see *Give Brigalow the root first* |
| **That has a private key in it** | You were sent a `.pfx`, or chose the wrong file | Ask for the certificate only |
| **That’s the certificate request, not the certificate** | You loaded your own request | Send it to the authority, and load what they send back |
| **Marks something as critical** | Your authority adds something that Brigalow can’t check | Ask them to issue it without that |

## 4.8 Add a key

You need the Key custodian role.

1.  On Azure, make the key first and add it to the server’s settings (SOP 8, steps 3 and 4). With your own HSM, Brigalow makes the key for you.

2.  Open **Keys** and choose **Add a key**. Choose the project. On Azure, enter the key’s ID from the settings. Otherwise, choose what the key is for and leave the algorithm on RSA-3072.

3.  Choose **Add key**. The key’s own page opens.

4.  Enter the name for the certificate, such as `CN=Example Code Signing, O=Example`, and choose **Create certificate request**. Choose **Download the request**, and send it to your certificate authority with the words on the page.

5.  When the certificate comes back, choose the files under **Certificate files you were sent**, then **Load certificate**.

6.  Check who it was issued to and when it ends. **You can’t change it after the next step.** Then choose **Activate key**. If something looks odd, a yellow box says what:

    ![A certificate with another name than the one asked for](images/key-doubts.png)

    *Figure 5. A certificate with another name than the one asked for*

    ![A key that’s ready to activate, with its certificate below](images/key-next.png)

    *Figure 6. A key that’s ready to activate, with its certificate below*

7.  Give your Windows team the certificates under **For your computers**, on the same page. Guide 9 says how to send them out.

    ![The certificates that every computer needs](images/for-computers.png)

    *Figure 7. The certificates that every computer needs*

8.  Ask an administrator to create a policy that uses the key.

A key for Azure Artifact Signing has no request to send. Choose **Get the certificate from Artifact Signing** instead of steps 4 and 5.

## 4.9 When nothing can be signed

A box at the top of the **Overview**, **Keys** and **Policies** says so when a key that uploads need doesn’t sign. Administrators, project administrators, key custodians and auditors see it. It’s red, and it goes once uploads use a key that works.

| What it says | What it means | What to do |
|----|----|----|
| **The authority has revoked the signing certificate** | Brigalow has turned off the key. Nothing more is signed, and nobody can download what it signed | Ask the authority why first. If somebody could have misused the key, follow SOP 9. Then replace the key |
| **The signing key has been turned off** | Somebody disabled it. The same things stop | Replace the key |
| **The signing certificate has expired** | Nothing more is signed. People can still download what’s signed already | Replace the key (SOP 8) |
| **Brigalow can’t tell whether the signing certificate was revoked** | This one is yellow. Files wait for up to a day, and are signed once there’s a list | Ask whoever runs Brigalow to look at the address in the box |

If only some policies are affected, the heading says that **some** files can’t be signed. If it’s only the one for programs or for Office macros, it says so. On **Keys**, an expired certificate has a box of its own.

People who upload see a shorter warning on **Scripts** and **Folders**. It tells them to wait before they upload, or, if files will only wait, that they can go on.

After a list comes back, the yellow box can stay for up to half an hour, until Brigalow looks again or signs a file.

## 4.10 Renewing a certificate

Brigalow never puts a second certificate on a key that’s in use. When a certificate is due to expire, you make a new key, get a certificate for it, and move the policies across. Start **two months** before it expires, because your certificate authority and your Windows team both need time.

On Azure, both keys can be connected at once, so nobody has to stop signing while you wait for the certificate. SOP 8 has the steps.

## 4.11 Check whether your authority has revoked it

An authority can say that a certificate isn’t good any more, for example because somebody reported that its key was misused. It puts the certificate on a list that it publishes. **Brigalow only looks at that list if you say where it is.**

1.  Ask your authority for the web address of its list of revoked certificates (its *CRL*). It starts with `http://` or `https://`. An `ldap` address doesn’t work. Microsoft’s authority often has only that at first, so its administrator has to add a web address.

2.  Check that Brigalow’s network can reach it. If the list is on your own network, that’s part of connecting the networks.

3.  On Azure, add it to `$W/app-command`, then run `source "$W/app-command"`:

    ``` bash
    --revocation-list http://pki.example.gov.au/issuing-ca.crl
    ```

    Use the option again for each list, up to eight. The list of the authority that issued your certificate is the one that’s needed. The root’s list is useful as well. With Docker or Helm, it’s `[revocation]` in the configuration, with `lists = ["http://…"]`, and a full path to a file works too.

From then on:

| What the list says | What happens |
|----|----|
| The certificate isn’t on it | Files are signed as usual |
| It’s been revoked | It can’t be activated. **If a key was using it, Brigalow turns the key off,** as a key custodian would in an emergency. Nothing more is signed with it, and nobody can download what it signed. The **Overview**, **Keys**, **Policies** and the key’s page say why. Administrators and key custodians get an email, if email is on |
| There’s no current list, or it’s from another authority | Files that are ready wait for up to a day, and are signed once there’s a list. Nobody has to approve them again. Files that a pipeline signs by their hash fail, and can be sent again |

**It takes a while to notice.** Brigalow fetches the list about once an hour, and your authority may only publish a new one each day or each week. If Brigalow can’t get a new list, it goes on with the one it has until that runs out. So if you know that a key was misused, don’t wait for the list: follow SOP 9.

**This can’t be undone,** even if your authority takes the certificate off its list. You need a new key and a new certificate. The audit log has `key.certificate_revoked` and `key.disabled`, both by *system*. An older list that somebody puts in the way changes nothing.

> **Warning:** **Don’t have an old certificate revoked just because it’s been replaced.** People could no longer download files it signed. Let it run out instead (SOP 8).

![The Overview after the certificate was revoked](images/overview-key-revoked.png)

*Figure 8. The Overview after the certificate was revoked*

![The key’s page after its certificate was revoked](images/key-revoked.png)

*Figure 9. The key’s page after its certificate was revoked*

**It doesn’t call back copies that people already have.** Windows can refuse those files, if your computers check for revoked certificates. It usually still accepts a file with a timestamp from before the date that the authority gives. Ask your Windows team.

Certificates from Azure Artifact Signing aren’t checked. Microsoft looks after those, and they change each day.

## 4.12 If a key might be compromised

The key can’t be copied out of the HSM, but someone who took over the server could ask it to sign things. Follow SOP 9 straight away. In short: disable the key, find out what it signed, then decide whether to stop trusting the certificate.

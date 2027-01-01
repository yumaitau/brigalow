# Brigalow and the ISM

How Brigalow relates to the controls in the Australian Government's [Information Security Manual](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism), **release 2026.12.18** (December 2026). It lists the controls that matter for a signing service, and not the whole manual.

**This isn't an assessment, and nobody has made one.** Your organisation chooses its controls and authorises its own system (ism-1634). Use these lines in your system security plan, and check them in your own installation.

| Word | What it means here |
| --- | --- |
| **Supports** | Brigalow does its part, and a test or a record shows it. You still have to do yours |
| **Partly supports** | It does some of it. The line says what's missing |
| **Agency's task** | Brigalow does nothing for this one |
| **Not applicable** | The control is about something Brigalow doesn't have |

Evidence was checked against the source on 2 January 2027, for version 1.122. `AT-…` is a test in [the acceptance tests](../acceptance-tests.md), which run for every change.

## Application control

This is why an organisation would use Brigalow. It gives Windows something to check. **Windows does the checking, so nothing here works until you turn that on.**

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-0843, 1490 and 1656: application control on workstations and servers | Agency's task | Gives you signed files that your rules can recognise | Turn on App Control on every computer | [Windows test](../proof/windows-lab/README.md), 24 December 2026 |
| ism-1657: only an organisation-approved set can run | Partly supports | Checks and signs PowerShell scripts, programs, libraries, installers and Office macros. A person approves what the checks can't clear, and every program, installer and macro. It doesn't sign compiled HTML, HTML applications or control panel applets | Write the rules, and cover everything Brigalow doesn't sign | AT-SCR-02 to 05, AT-PRG-01, AT-MAC-01 |
| ism-1658: drivers | Agency's task | Refuses drivers | Use Microsoft's own signing for them | AT-PRG-03 |
| ism-0955: hash, publisher or path rules | Supports | One certificate for a publisher rule, and a list of hashes of files you've stopped | Choose the kind of rule | [App Control test](../proof/app-control/README.md), [block list](../proof/block-list/README.md) |
| ism-1471: publisher names **and product names** | Partly supports | Gives you the publisher name. It doesn't add a product name to a file. A script can't have one | Add product names to rules for programs that have them. Our own tests used the publisher only | [App Control test](../proof/app-control/README.md) |
| ism-1582: rules validated at least once a year | Partly supports | Lists everything it signed, and finds signed files on a share. If you turn it on, it asks each signed file's owner every 1 to 36 months whether the file is still needed, and keeps the answer. **It reminds and records. It doesn't check your rules, and never stops a file because nobody answered** | Validate the rules, and follow up what's overdue (SOP 30) | [Signing report](../guides/signing-report.md), AT-OWN-03 to 05 |
| ism-0846, 1392, 1544, 1659, 1660 and 1746 | Agency's task | Nothing. Its block list isn't Microsoft's | Set these in App Control, and collect its events | |

## PowerShell

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-1622: Constrained Language Mode | Supports | In our test with App Control, scripts it signed had full access, and others were restricted | Turn on App Control, which sets the mode | [App Control test](../proof/app-control/README.md) |
| ism-1491, 1621, 1623 and 1624 | Agency's task | Nothing. These are Windows settings and logs | Set them in Group Policy or Intune | |

## Office macros

Signing macros is off until you turn it on.

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-1890: macros are checked for malicious code before they're signed | Supports | Scans each file for malware, applies its own rules, and always asks a person who didn't send it | Choose reviewers who read VBA | AT-MAC-01 |
| ism-1674: only macros from a sandbox, a Trusted Location or a trusted publisher | Supports | Signs them with your certificate | Put the certificate in Trusted Publishers, and set the Office policy | [Office test](../proof/office-macros/README.md) |
| ism-1891: only V3 signatures | Supports | Makes V3 signatures and no others | Set the policy that refuses the rest | AT-MAC-04 |
| ism-1673: macros can't call Win32 | Partly supports | Points such calls out to the reviewer. It doesn't block them | Turn on the attack surface reduction rule | AT-MAC-02 |
| ism-1487, 1488, 1489, 1671, 1672 and 1675 | Agency's task | Nothing | Set the Office policies | |

## Who gets in

Brigalow has no passwords of its own. People sign in through your identity provider with OpenID Connect, so your rules for sign-in apply.

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-1546: users are authenticated first | Supports | Every page and every API call needs a session, a token or a build's own identity, apart from signing in, health checks and the site's own pictures and styles | | AT-ID-01, AT-TEN-01 |
| ism-0974, 1173, 1401, 1504 and 1505: multi-factor authentication | Agency's task | Accepts your provider's answer. It doesn't check how somebody signed in | Require it in your provider, for everyone who uses Brigalow | [Azure guide](../documents/source/azure/01-guide.md), section "Protect sign-in" |
| ism-1682, 1872 and 2011: phishing-resistant | Agency's task | The same | The same | |
| ism-1683: multi-factor authentication events are logged | Agency's task | Logs who signed in and sign-ins that weren't finished, but can't tell whether they used multi-factor authentication | Collect your provider's log | |
| ism-1403: lockout after five failures | Not applicable | It has no passwords to guess | Set it in your provider | |
| ism-1559: password strength | Not applicable | The same | The same | |
| ism-2044: no default credentials | Supports | There are none. The installation makes every secret it needs | Look after the private folder | [Azure guide](../documents/source/azure/01-guide.md), section "Where the passwords are" |
| ism-2048: people can't change their own privileges | Supports | Nobody can change their own access, administrators included | Have at least two administrators | AT-USR-01 |
| ism-2049: signing in again when privileges change | Partly supports | A change made in Brigalow ends that person's sessions at once. **After a change to a group, they aren't asked again straight away:** it counts within 5 minutes for approving and giving access on the website, and within an hour for the rest | Block people who leave in Brigalow, and not only in the group | AT-USR-01, AT-ID-08 |
| ism-0430: access ends the same day | Partly supports | Blocking somebody ends their sessions and API tokens at once. A build that's trusted without a token stays open until you cut it off (SOP 27). There's no automatic link to your staff system | Follow SOP 3, which says how long each way in stays open | AT-USR-01 |
| ism-1404 and 1648: access ends after 45 days without use | Partly supports | Lists how long ago each person signed in. It doesn't turn anyone off | Use that list in your access review (SOP 5) | AT-USR-01 |
| ism-0428: session lock after 15 minutes, 12 hours at most, then signing in with everything again | Partly supports | Locks after 15 minutes without use, hides the page, and ends after an hour whatever happens. Then it asks your provider for a full sign-in. **Somebody who knows how can take that request out of the address, unless your provider sends the time of the last sign-in.** A site from before version 1.109 doesn't lock until you turn it on | Turn it on with `--lock-after 15`, add the `auth_time` claim, and lock the computer too | AT-ID-10 |
| ism-2063: cookie flags | Supports | `HttpOnly`, `Secure` and `SameSite=Strict` | | AT-WEB-01 |
| ism-2065 and 2066: session identifiers, kept on the server | Supports | 256 random bits. The server keeps only a hash, and can end any session | | AT-WEB-01, AT-USR-01 |
| ism-2067: single logout | Partly supports | Signing out of Brigalow signs you out of your provider too, once it's set up. **Signing out somewhere else doesn't end the session in Brigalow,** which then lasts an hour at most | Set `logout_url` if you don't use the Azure tool | AT-ID-10 |
| ism-0408: logon banner | Agency's task | Has no banner of its own | Use your provider's sign-in page, such as company branding in Entra ID | |
| ism-1611, 1612, 1614 and 1615: break glass accounts | Agency's task | Nothing special: such an account is an administrator like any other | Keep one in your provider, and test it | [Azure guide](../documents/source/azure/01-guide.md), section "Protect sign-in" |
| ism-1613: their use is logged | Supports | Their sign-ins, decisions, downloads and changes are logged. Pages they open aren't | Set an alert for the account's name in your SIEM | AT-AUD-01 |

## Logs

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-2051: enough events to detect an attack | Partly supports | Logs uploads, results, decisions, signatures, downloads, exports, and changes to people, keys, policies, tokens and settings. Refused actions and failed sign-ins are logged, with a limit for each person, address and hour. **Opening a page isn't logged** | Decide which events you want alerts for | [Audit events](audit-events.md) |
| ism-0585: what each event holds | Partly supports | Time, person, file, what happened and the network address. **It doesn't know which computer it was,** and a site from before version 1.109 has no addresses until you turn them on | Match addresses with your own network's log | [Audit events](audit-events.md) |
| ism-1910 and 2015: API calls are logged | Partly supports | Calls that change something are logged. Calls that only read aren't | | AT-AUD-01 |
| ism-1911: errors and crashes are logged centrally | Partly supports | On Azure they go to your Log Analytics workspace. They aren't part of the audit feed | Keep that log too | |
| ism-1405: a central log | Supports | Sends each entry to Sentinel, Splunk, or anything that takes syslog over TLS or HTTPS | Connect it, and look at it | AT-SIEM-01 |
| ism-1984: encrypted on the way, with approved cryptography | Partly supports | It won't send without TLS. It offers AES-GCM first, and also accepts ChaCha20-Poly1305 | Allow only AES-GCM at your SIEM | AT-SIEM-01 |
| ism-1815 and 1985: logs are protected | Partly supports | The website can add entries and can't change or delete them. Each is linked to the one before. **Somebody who controls the database could rebuild the whole log,** and your SIEM's copy would show that | Keep that copy where Brigalow's operators can't change it | AT-AUD-01, AT-AUD-02 |
| ism-2052: no sensitive data in logs | Partly supports | No file contents, tokens or keys. File names, ticket numbers and reasons are stored as people type them | Tell people what not to type | |
| ism-0988: one accurate time | Supports | Every entry uses the database server's clock, in UTC. The overview warns if the web server's clock differs | | `two_good_clocks_are_never_called_wrong` in the source |
| ism-0580, 0582 and 1228 | Agency's task | Nothing | Your monitoring policy, and people who look | |

## Cryptography

The [cryptographic inventory](cryptography.md) has every use.

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-0471: approved algorithms only | Partly supports | RSA 3072 or ECDSA P-256 with SHA-256 for everything it signs in production. With RSA, a policy can ask for SHA-384 or SHA-512 for uploaded files. Its TLS connections also accept ChaCha20-Poly1305 and X25519. We haven't confirmed whether ASD approves those | Confirm the list with your assessor | [Inventory](cryptography.md) |
| ism-0476: RSA of at least 2048 bits, preferably 3072 | Supports | The Azure installation only accepts 3072 | | [Inventory](cryptography.md) |
| ism-1766: SHA-2 of at least 224 bits, preferably SHA-384 or SHA-512 | Supports | SHA-256 unless you choose another. A policy can use SHA-384 or SHA-512 for scripts, programs and installers, with an RSA key. Macros, timestamps and the audit log use SHA-256 | Decide which hash you want, and make your policies with it | AT-POL-05, [Inventory](cryptography.md) |
| ism-2050: signatures are checked against a trust chain, and for revocation | Partly supports | Before it gives a file out, it checks the signature, the chain, the dates and the purpose. With `--revocation-list`, it also looks for its own certificate on your authority's list before it signs, and about once an hour. If it's there, files can't be downloaded either. **That's off until you choose it,** and it doesn't cover timestamps or Azure Artifact Signing | Choose it. If your authority revokes the certificate, follow SOP 9 | AT-SCR-02, AT-CERT-03, AT-CERT-04, [Inventory](cryptography.md) |
| ism-0507: procedures for managing keys | Supports | Written procedures for making, replacing and stopping a key, which we've tried | Name the custodians, and make the procedures yours | SOPs 8 and 9, [key change](../proof/key-change/README.md) |
| ism-1277: database traffic is encrypted | Supports | The site uses TLS and checks the server's certificate. On Azure, set-up jobs encrypt but don't check it | | [Connections](connections.md#inside-the-installation) |
| ism-1139: only the latest TLS | Partly supports | **Accepts TLS 1.2 as well as 1.3,** because some services still need it | Refuse 1.2 at your own front door if you can | [Inventory](cryptography.md) |
| ism-1369: AES-GCM for TLS | Partly supports | Offers it first. It also accepts ChaCha20-Poly1305 | | [Inventory](cryptography.md) |
| ism-1552: HTTPS only | Supports | Browsers are told to use nothing else for a year | | AT-WEB-01 |
| ism-1424: security headers | Supports | `Content-Security-Policy`, `Strict-Transport-Security` and `X-Frame-Options` on every page | | AT-WEB-01 |
| ism-1917 and 2073: post-quantum algorithms | Agency's task | **Not ready.** Azure Key Vault doesn't offer these keys for use yet. There's [a plan](../decisions/0020-post-quantum.md), and it depends on other companies | Put Brigalow in your transition plan | |
| ism-2083: cryptographic bill of materials | Supports | Here it is | | [Inventory](cryptography.md) |

## Software and supply chain

These are about Brigalow's own software.

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-2223: signing operations in a release process are logged and monitored | Supports | Logs each request, decision and signature, and sends them to your SIEM | Set alerts, and compare with the vault's own log (SOP 9) | AT-AUD-01, AT-SIEM-01 |
| ism-2059: uploads limited to certain types, and scanned first | Partly supports | Takes only the types you allow, and scans each for malware before anyone can download it. **The file is in the database before the scan,** where nobody can open it | Rebuild the sandbox image often (SOP 12) | AT-SCR-08, AT-SCR-06 |
| ism-1817, 1818, 2013 and 2014: API clients are authenticated and authorised | Supports | Every call that reads or changes something needs a session, a token or a build's identity, and the right role | | AT-TEN-01, AT-ID-01 |
| ism-1796 and 1797: **your** programs, installers and updates are signed | Supports | Signs them, after a person has approved them | Use it in your build | AT-PRG-01 |
| ism-1796 and 1797: **Brigalow's own** are signed or have checksums | Partly supports | You build it from source. Each version has a list of SHA-256 checksums for every file, and one code for the whole list. **Nobody signs it** | In a fresh clone, compare Git's code and this one by another route, then check your copy, every time | [Checking a release](releases.md) |
| ism-1730: software bill of materials | Supports | Each version has one in the CycloneDX format, and a command makes one from each image you build | Run that command after each build, and keep the lists | [Checking a release](releases.md) |
| ism-2056: build provenance | Partly supports | Each version has a record of its commit, tools and base images. **It isn't signed,** and you do the build itself | Keep your own build log, with the lists of your images | [Checking a release](releases.md) |
| ism-2154: pinned dependencies | Partly supports | Libraries, build actions and the main base images are pinned. The Windows base image and Debian packages aren't | Scan the images you build | `Cargo.lock`, `Dockerfile` |
| ism-0402: tested with SAST, DAST and SCA | Partly supports | Every change runs a check of known flaws in libraries, a secret scan, lint, fuzzing and the acceptance tests. **There's no SAST or DAST tool, and no outside company has tested it** | Arrange an independent test | [CI](../../.github/workflows/ci.yml) |
| ism-1755 and 1756: a way to report a flaw | Partly supports | A private form, and an answer within five business days. There's no written procedure for the rest | | [Security policy](../../SECURITY.md) |
| ism-1798: hardening guide | Supports | Here it is | Follow it | [Hardening](hardening.md) |
| ism-1569: who is responsible for what | Supports | Here it is | Agree it with whoever supplies Brigalow to you | [Responsibilities](responsibilities.md) |
| ism-2053: removal, and what happens to the data | Supports on Azure, partly elsewhere | The Azure guide removes everything, and says what stays in recycle bins | Export what you have to keep first | [Removal](operations.md) |
| ism-1511 and 1515: backups, and restoring them | Supports on Azure | Azure makes them. We've restored one and moved a site to it | Choose how long to keep them, and practise (SOP 15) | [Recovery](operations.md) |

## Email

| Control | Brigalow | What it does | What you do | Evidence |
| --- | --- | --- | --- | --- |
| ism-0270: protective markings on emails | Agency's task | **Its emails have no marking, and it never adds one by itself** (ism-0271). They contain file names, ticket numbers and reasons, and never the file | Decide whether to turn email on. ism-0271 says that marking tools don't add markings by themselves, so ask your assessor about automatic messages | [Email](../guides/email.md) |

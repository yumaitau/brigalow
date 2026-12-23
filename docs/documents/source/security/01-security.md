# The short version

Brigalow holds the authority to put your organisation's name on a script. If someone could misuse that, they could run anything on your computers and it would look approved. Everything in this document follows from that.

| Question | Answer |
|---|---|
| Can someone steal the signing key? | It's made in an HSM and marked non-exportable. Brigalow can use it but can't read it |
| Can one person get a risky script signed alone? | No. Someone other than the author has to approve it |
| Can an administrator override a block? | No. There's no such feature |
| Can someone hide what they did? | The audit log can't be edited through Brigalow, and a copy goes to your SIEM |
| What if a check fails or times out? | The script isn't signed |
| Is it certified, or tested by an outside company? | **No.** See section 9 |
| How far has it been tested? | End to end on a real Azure site, on Windows, and with automated tests. Section 9 lists what hasn't been |

## What Brigalow can't protect you from

Be clear about these with anyone relying on it.

- **Two people working together.** An author and an approver who agree can get a risky script signed. The log will name them both.
- **A reviewer who doesn't read.** Brigalow shows them what matters, but can't make them look.
- **A clever script the checks don't recognise.** Clean means nothing bad was seen.
- **The rest of an Office file.** Brigalow checks and signs macros and forms, not cells, text or pictures. If a macro takes a command from a cell, someone can change that cell without breaking the signature.
- **Someone who controls the server.** They could ask the HSM to sign things until they're stopped. They couldn't take the key away.
- **Computers that don't enforce signing.** That's a Windows setting, covered in the *Administrator Guide*.

# Principles

| Principle | What it means here |
|---|---|
| **Fail closed** | A missing, late, mismatched or incomplete check never leads to a signature. There's no fallback to a weaker key |
| **Two people for anything risky** | The author can't approve. Key custodians can't upload or approve. Nobody can change their own access |
| **Evidence, then decision** | The sandbox rates what it finds, before the script runs. Brigalow turns those ratings into sign, review or block, and checks the report belongs to this script |
| **Least privilege** | Brigalow's Azure identity can read and sign with keys, fetch its images, start and delete sandboxes, and add audit entries. If you turn on email, it can send from one mailbox. It can't change, copy or delete keys |
| **Nothing sent is trusted** | Every request is checked again on the server, whatever the page showed |
| **Leave a trail** | An action and its audit entry are saved together, or not at all |
| **No hidden powers** | There's no key export, no approve-all, and no override |

# What's worth protecting

| Asset | Why it matters | Where it is |
|---|---|---|
| Signing key | Whoever can use it can sign as your organisation | Key Vault HSM |
| The right to ask for a signature | Accounts, approvals and policies are ways to use the key | Entra ID and the database |
| Audit log | You need it to work out what happened | Database, and your SIEM |
| Uploaded scripts and Office files | They can reveal server names and how you work. An Office file can contain anything that was in the document | Database |
| Certificates your computers trust | Whoever adds one can run scripts on them | Group Policy or Intune |

# Where trust changes

![Trust boundaries](diagrams/boundaries.png)

| Boundary | What crosses it | How it's controlled |
|---|---|---|
| **B1** Build machines to Brigalow | Scripts or fingerprints, and an identity | Short-lived identity from the build system, checked against exact rules. Or an API token tied to one project and policy |
| **B2** Browsers to Brigalow | Pages, uploads and decisions | HTTPS, session cookies, a check that each change came from our own page, and no code from other sites |
| **B3** Brigalow to the HSM | Fingerprints to sign | Managed identity that can read keys and sign, and nothing else. Every signature is checked before it's used |
| **B4** Brigalow to the database | Everything it stores | Encrypted connection. A login that can't change or delete audit entries. The database also refuses a query for the wrong organisation, which guards against mistakes in our code |
| **B5** Brigalow to timestamps, SIEM, gates, email and threat feeds | Fingerprints, audit entries, small signed messages, emails. Threat lists come back | HTTPS or TLS with a checked certificate. No redirects. Addresses come only from the operator |
| **B6** Operators to Brigalow | Settings, database changes | A separate database login that never reaches the website |
| **B7** Brigalow to the sandbox | One script or Office file, and a report coming back | The sandbox is treated as hostile. See section 6 |

# What could go wrong

The last column names the automated test for each threat, where there is one. We run the full set before putting a new version on the test site. The public build runs part of it.

| Threat | Control | What's left | Test |
|---|---|---|---|
| Someone steals a key from a computer | Keys never leave the HSM, and there's no export | Nothing to steal | AT-KEY-03, with a software HSM. Azure's keys are checked when Brigalow starts |
| Someone approves their own script | The author is excluded in the core rules, not only on the page | Two people working together | AT-APR-02 |
| An administrator gives themselves more power | Nobody can change their own access. Custodian comes only from Entra ID. Changes made in Brigalow are logged and sign the person out | Someone who controls two accounts, or who manages the groups in Entra ID. Group changes are in Entra ID's log, not Brigalow's | AT-USR-01 |
| Someone who's been blocked keeps working | Every request checks for a block. Blocking ends sessions and API tokens | None known | AT-USR-01 |
| Reviewers wave things through | They see the findings, the source and the author. There's no approve-all. Rejecting needs a reason | A careless reviewer | AT-SCR-03, AT-SCR-07 |
| Someone poses as a colleague with a similar name | Sign-in names are shown beside shared names. Hidden characters are removed. Names never decide anything | A reviewer who only reads the name | AT-ID-05 |
| A dangerous finding is hidden among hundreds of small ones | The most serious are always kept and shown first | None known | AT-SCR-08 |
| A script behaves itself in the sandbox | Clean behaviour isn't enough. Every command must be on a list of harmless ones, or a person decides | Something new that looks harmless | AT-SCR-06 |
| A script attacks the sandbox | No way out, no Azure identity, no rights, one use, then deleted | A flaw in Azure's container isolation | AT-SCR-06, and a probe on Azure |
| A fake or replayed scan result | Each report is tied to one upload by a random number and the script's fingerprint. Scanning finishes before the script runs | A file that takes over the scanner itself could fake a clean report | AT-SCR-05 |
| Someone goes around the checks and asks for a signature directly | The script key refuses anything that didn't come through the portal | None known | AT-SCR-04 |
| A stolen session | Secure cookies, one hour at most, and pages that can't run outside code | A session used on the person's own computer | AT-WEB-01 |
| A stolen build token | Tied to one project and policy, 30 days at most, and can be revoked | Until it's revoked, it can submit scripts, which still go through the checks | AT-SCR-09, AT-TEN-01 |
| Someone edits the audit log | The database login can't. Entries are chained. A copy goes to the SIEM | A database owner could rewrite it all. The SIEM's copy would show that | AT-AUD-01, AT-AUD-02 |
| Audit entries don't reach the SIEM | Brigalow keeps its place, tries again, and shows the problem | Syslog doesn't confirm arrival | AT-SIEM-01 |
| Someone in another organisation sees your data | Every record has an owner, checked in the database as well as in the code | None known | AT-TEN-01 |
| Someone approves a script through an email, or tricks a reviewer with a fake one | Emails only link to the script's page, which needs a sign-in. No link decides anything | A convincing fake. The *User Guide* says how to check | AT-MAIL-01 |
| Brigalow's identity sends email as someone else | Exchange limits it to one mailbox, even when the mailbox is in another tenant | An administrator who grants more than the guide says | Checked by hand |
| A threat feed is wrong, hostile or down | A feed can only make results stricter, never get a script signed. Its text is limited and cleaned | A wrong entry blocks good scripts until an operator ignores it | AT-INTEL-01 |
| A script is found to be harmful after it's signed | Signed scripts are compared again when a list changes. A match stops downloads and tells administrators | Copies already on computers still run | AT-INTEL-01 |
| An Office file shows a reviewer one thing and runs another | Brigalow rebuilds the macros from the code it showed, and leaves out the compiled copy and old signatures. It refuses a file that could be read two ways, and points out hidden modules and links to other files | Someone could add a compiled copy after signing. In our test, Office 2024 ignored it whenever it checked signatures, but ran it when all macros were allowed. Forms are signed whole, but the reviewer sees only the plain English text Brigalow finds in them | AT-MAC-01, AT-MAC-02 |
| A macro does harm that no check sees | A person has to approve every macro, whatever the checks say | A reviewer's mistake | AT-MAC-01 |
| A signed macro takes its orders from a cell | The page and the guide tell reviewers that cells aren't signed, and to ask why the code uses them | A reviewer who doesn't notice | None. It relies on the reviewer |
| A damaged or huge Office file stops Brigalow working | Limits on its size once unpacked, on its parts and on its code. Every build also feeds damaged files to the code that reads them | A flaw in the code that reads Office files. It runs in Brigalow itself, not in the sandbox | Fuzz test in every build |
| Too many requests | Limits per person and token, on size, and on how much runs at once | A large attack on the network itself | AT-OPS-02 |
| Secrets end up in logs | Secrets come from Key Vault, files or the environment, and are hidden in messages | Secrets people put in their own scripts | AT-OPS-01 |
| Someone steals a password from the vault | Closed to the internet. Nobody has a role that opens it, and each identity can read only its own | An Azure Owner can give themselves access. The vault's log would show it | Checked on Azure |
| Brigalow's Azure identity is stolen | It's useless against the vault from outside Brigalow's network. SOP 9 cuts it off completely | Someone who controls the server itself can use it until then | Checked on Azure |
| A component with a known flaw | Rust components are pinned and checked against a public list in every build | Flaws nobody has reported. The system packages in the images aren't checked automatically | Build audit |

# Running untrusted scripts safely

The riskiest thing Brigalow does is run a script it knows nothing about.

![How a script is checked](diagrams/scan.png)

| Layer | What it does |
|---|---|
| **Checked first** | Malware scanning and code rules finish before the script runs. If either finds something serious, it's never run |
| **One container each** | A new one for every upload, deleted afterwards. If deleting fails, it still stops by itself |
| **No way out** | The network blocks all outbound traffic. Azure's own DNS and metadata services need separate rules, which the template adds. We tested this with a probe script on Azure |
| **Nothing to steal** | No Azure identity, no passwords, and no other scripts inside |
| **No rights** | It runs as an ordinary user, can't gain more rights, and has limits on memory, files and processes |
| **Watched from outside its reach** | The recorder runs as a different user. The script can't read its evidence or stop it |
| **45 seconds** | Then it's stopped, and a person reviews it |

The sandbox runs Linux, so a script that only does harm on Windows can look quiet there. That's why a quiet run never leads to a signature by itself.

**Office files are never run or opened.** The sandbox only scans them for malware. Brigalow reads their macros itself, and a person decides unless the checks block the file.

## What the rules treat as dangerous

These block the script, and nobody can override them. The rules look for the common forms of each one. Other ways of doing the same thing go to a reviewer.

- a match with known malware, or a file on a threat list
- a domain, address or link on a threat list, unless you choose to send those to a reviewer
- code that PowerShell can't read
- downloading code and running it, or decoding hidden text and running it
- starting PowerShell with an encoded command
- changing Microsoft Defender settings, or trying to turn off script scanning
- tools often misused to load malware, such as `certutil`, `mshta` and `regsvr32`
- injecting code into memory, or loading a program straight from memory
- names of password-stealing tools
- clearing or removing event logs

These block an Office macro:

- a match with known malware or a threat list, as for scripts
- starting PowerShell with a hidden command
- downloading something, saving it and starting a program
- tools often misused to load malware
- changing Office's own macro security settings
- using Windows functions that put code into memory
- names of password-stealing tools

# Identity and access

![Signing in](diagrams/signin.png)

- **Sign-in** uses OpenID Connect with PKCE through your identity provider. Brigalow never sees a password.
- **Each answer is checked:** its signature, who issued it, who it's for, when it expires, and that this browser asked for it.
- **People are identified by their permanent ID,** not their name or email address, which can change or be reused.
- **Sessions** last an hour at most. The token is stored only as a hash.
- **Changing or blocking someone** ends their sessions at the same moment.
- **Multi-factor authentication** is up to Entra ID. Require it there.

The full table of roles is in the *Administrator Guide*, guide 1.

## Command-line sign-in

This is off unless you turn it on. It lets someone already signed in to the Azure CLI use Brigalow with the same roles. Anyone who controls that person's unlocked computer could do the same.

Key custodians need it, because keys have no page of their own. If you turn it off after set-up, plan how you'd turn it back on in an emergency.

# Keys, secrets and cryptography

| Item | What we use |
|---|---|
| Script signing key | RSA 3072-bit, made in Azure Key Vault Premium's HSM, non-exportable |
| Fingerprints | SHA-256 |
| Signature format | Microsoft Authenticode, in CMS (PKCS #7). Office macros use Microsoft's V3 macro signature |
| Timestamps | RFC 3161, from one service whose certificate is pinned |
| Connections | HTTPS or TLS with certificate checking always on |
| Audit chain | SHA-256 over a standard form of each entry (RFC 8785) |

Brigalow doesn't contain any home-made cryptography. It uses published Rust libraries and the HSM.

| Secret | Where it's kept | Who can read it |
|---|---|---|
| Signing key | HSM | Nobody |
| Database password for the website | Key Vault | Brigalow, and database set-up jobs |
| Database owner's password | Key Vault | Database set-up jobs only. The website can't |
| Password for fetching the sandbox image. It can fetch that one image and nothing else | Key Vault | Brigalow |
| Threat feed passwords | Key Vault. Brigalow reads one each time it updates that list, and keeps no copy | Brigalow |

The vault protects all of them the same way:

- **It's closed to the internet.** Only Brigalow's own network can reach it.
- **Nobody is given a role that opens it.** The tool makes each password in memory and passes it straight to Azure, so no person or file ever has it.
- **Each identity can read only the passwords it needs.** Set-up jobs use a separate identity, which code inside the job can't use.
- **Every use is logged,** and nothing can be deleted for good until its recovery period ends.

Everything else on Azure signs in as a managed identity, with no password at all. That includes the audit log's connection to Microsoft Sentinel. The log workspace refuses shared keys.

::: warning
Someone with **Owner** on the resource group can give themselves access to the vault. Someone with **Contributor** can read the passwords the website is using, and change what it runs. Treat both roles like administrator access to Brigalow, and make them temporary.
:::

# What's been tested, and what hasn't

## Tested

| What | How |
|---|---|
| The controls in section 5 | 149 automated tests, against a real database, a software HSM and a test identity provider. All passed on 24 December 2026 |
| The sandbox's network | A script on the live test site tried Azure's DNS and metadata services and the internet. Nothing got through |
| Restoring the database | A real restore on Azure. Every audit entry was there |
| Script signatures | Checked with OpenSSL and `osslsigncode`, which are independent of Brigalow, and on Windows PowerShell 5.1 |
| App Control and `AllSigned` | On Windows Server 2025 |
| Audit log | Verified on the live test site. An edited copy was refused |
| SIEM delivery | To a real Azure Log Analytics workspace. Every entry arrived |
| Email | A real review email, sent from a Microsoft 365 mailbox in another tenant without a password. The reviewer received it |
| Source code | An AI-assisted review on 12 November 2026. It found one problem, now fixed. The script portal, Azure signing, command-line sign-in, user pages, SIEM feeds and Office macros were added after that and weren't part of it |
| Signed macros | Opened in Excel, Word and PowerPoint 2024 on 24 December 2026, with the strictest settings on. Signed files ran, and unsigned, altered and untrusted ones didn't |
| Reading Office files | Brigalow works out the same fingerprint as Microsoft's own tool for four files made in Office 2024. We fed it 15,015 deliberately damaged files on 23 December 2026 with no failures, and every build repeats a shorter run |
| Known flaws in Rust components | Checked in every build |
| Secrets in the source code | Scanned on every pull request and every change to the main version |

## Not tested

| What | Why it matters |
|---|---|
| **A penetration test by an outside company** | Someone who didn't build it will find things we didn't |
| **An independent review of the script portal** | It's the newest and most exposed part |
| Signed macros in Microsoft 365 Apps, and in versions of Office before 2024 | They may behave differently. SOP 19 has the test |
| Splunk, syslog and HTTPS feeds with real products | We used a stand-in |
| A real feed of harmful files and addresses | We used a stand-in, including outages and wrong answers. MITRE ATT&CK is connected for real, but has no files or addresses |
| Heavy use by many people at once | We've tested size and limits, not hundreds of users |
| The production design in the *Azure Deployment Guide* | It's a recommendation, not something we've built |
| Physical HSMs from other vendors | We tested with software that behaves like one |

## Not claimed

Brigalow isn't certified or assessed under FIPS 140, Common Criteria, IRAP or any other scheme. Azure services have their own certifications, which don't carry over to Brigalow.

# How it helps with ASD Essentials

In October 2026 the Australian Signals Directorate (ASD) evolved the Essential Eight into [ASD Essentials](https://www.cyber.gov.au/publication/essentials-for-enterprise-it). It rates each action as not effective, partially effective or fully effective in each group of systems, and asks for proof that controls keep working. This is a summary, so check ASD's wording before you rely on it.

::: warning
Brigalow doesn't make you compliant, and nobody has certified it. Your assessor decides.
:::

| Principle | What Brigalow does | What you still do |
|---|---|---|
| **Trustworthy software** (PRO-07). Only verified and authorised software runs | Checks each script, records who authorised it, and signs it so Windows can tell | Turn on App Control or `AllSigned`. Keep a register of exceptions with end dates |
| **Trustworthy software** (PRO-07). ASD's transition guide says arrangements for trusted macro publishers can be evidence | Has a person read every macro, then signs it with Microsoft's V3 signature. Office 2024 accepts it | Set Office to run only macros from trusted publishers, and turn macros off for people who don't need them |
| **Trustworthy software** (PRO-07). Administrative tools are limited to an approved set and known places | Gives you an approved set of administrative scripts | Limit where they run, and who can run them |
| **Cyber supply chain security** (PRO-16). Software is checked before use | Scans each script, compares it with threat lists and runs it in a sandbox | Everything that isn't a PowerShell script or an Office macro |
| **Centralised event logging** (DET-01). Logs are protected, and sent to a central store | Its own log is add-only and chained, and goes to your SIEM | Protect that store, and collect your other logs |
| **Secure administration** (PRO-05). Administrative changes are recorded | Records changes made in Brigalow to people's access, projects, policies and keys | Record changes to your Entra ID groups, and what scripts change on your computers |
| **Identity, credential and access management** (PRO-13). Passwords left in code are found | Spots one common way of writing a password in a script, and sends it to a reviewer | Use a proper secret scanner on your scripts and everything else |

**What it doesn't cover.** Watching what runs on computers (DET-04), computer settings (PRO-04), which include Office's macro settings, and the rest of ASD Essentials.

## If you still report on the Essential Eight

[ASD's transition guide](https://www.cyber.gov.au/publication/transitioning-from-the-essential-eight) says to keep meeting any obligation that asks for the Essential Eight. Old maturity levels don't turn into new ratings, but you can use evidence again if it's current.

| Requirement | Level | What Brigalow does | What you still do |
|---|---|---|---|
| Application control limits scripts to an approved set | 1 to 3 | Signs only scripts that passed checks or a reviewer, with a certificate your rules can name | Turn on App Control or AppLocker |
| PowerShell uses Constrained Language Mode | 3 | Signed scripts run with full access under App Control, and others are restricted | Enforce App Control |
| PowerShell events are logged centrally | 2 and 3 | Nothing. Windows makes these | Turn them on in Group Policy or Intune |
| Event logs are protected from change | 2 and 3 | Its own log is add-only and chained, and goes to your SIEM | Protect your other logs |
| Macros are checked for malicious code before they're signed | 3 | Scans each file, and a person reads every macro | Choose reviewers who read VBA |
| Only macros from a trusted publisher run, and only with a V3 signature | 3 | Makes only V3 signatures. Office 2024 accepts them with the V3-only policy on | Test your version (SOP 19), then set the Office policies in the *Administrator Guide*, guide 10 |
| Macros can't call Windows directly | 2 and 3 | Points these out to the reviewer | Block them on your computers |
| Macros are off for people who don't need them, blocked in files from the internet and scanned by antivirus, and people can't change the settings | 1 to 3 | Nothing. These are settings on your computers | Set them in Group Policy or Intune |

## Evidence for an assessor

| Evidence | Where it comes from |
|---|---|
| What was signed, blocked or rejected, who decided and why | The audit log, downloaded for Excel |
| Proof that nobody changed those records | The audit log downloaded as evidence and verified (SOP 13) |
| Regular reviews and tests | Your records from SOPs 5, 10, 13 and 15 |
| Unapproved scripts not running | Your own test on a computer. Brigalow can't show this |

# What you need to do

Brigalow is one part of the protection. These are yours.

| Do this | Why |
|---|---|
| Require multi-factor authentication and a managed computer | An approver's account can get scripts signed |
| Limit who has Owner and Contributor in Azure | They can change what runs |
| Turn on `AllSigned` and App Control | Without them, unsigned scripts still run |
| If you sign macros, set Office to run only those from trusted publishers | App Control and `AllSigned` don't control macros |
| Connect a SIEM and set up alerts | It's your independent copy of the log |
| Choose good threat lists, and look at matches the same day | A list is only as good as whoever runs it |
| Choose approvers who read PowerShell, and VBA if you sign macros | The review is only as good as the reviewer |
| Rebuild the sandbox image often | Its list of known malware only changes when you do |
| Tell people not to put passwords in scripts | Reviewers and auditors can read them, and Brigalow keeps them |
| Get an independent security review | We built this, so we aren't the right people to assess it |

# If you think something is wrong

| What happened | First step | Procedure |
|---|---|---|
| Someone may be misusing a signing key | Disable the key | SOP 9 |
| A bad script was signed | Find where it went, and stop it on computers | SOP 4 |
| An account may be compromised | Block it | SOP 3 |
| The audit log fails verification | Keep everything as it is, and compare with the SIEM | SOP 13 |
| A script matched malware or a threat list | Look at the author's computer, and stop any copies | SOP 17 |

To report a security problem in Brigalow itself, open the **Security** tab of the repository on GitHub and choose **Report a vulnerability**. Please don't open a public issue. We'll reply within five business days.

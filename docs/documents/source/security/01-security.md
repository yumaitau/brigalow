# The short version

Brigalow holds the authority to put your organisation's name on a script, an Office macro, a program or an installer. If someone could misuse that, they could run anything on your computers and it would look approved. Everything in this document follows from that.

| Question | Answer |
|---|---|
| Can someone steal the signing key? | It's made in an HSM and marked non-exportable. Brigalow can use it but can't read it |
| Can one person get a risky file signed alone? | Not with one account: whoever sends a file can't approve it. One person with two accounts can, and so can an approver whose build sends their own script. Section 5 has both |
| Can an administrator override a block? | No. There's no such feature |
| Can someone hide what they did? | The audit log can't be edited through Brigalow, and a copy goes to your SIEM |
| What if a check fails or times out? | The file isn't signed |
| Does a signature mean a file is safe? | **No.** It means the file passed your rules, or a named person approved it. If the signature still checks out, what was signed hasn't changed since |
| Is it certified, or tested by an outside company? | **No.** See section 9 |
| How far has it been tested? | End to end on a real Azure site, on Windows, and with automated tests. Section 9 lists what hasn't been |

## What Brigalow can't protect you from

Be clear about these with anyone relying on it.

- **Two people working together.** An author and an approver who agree can get a risky file signed. The log will name them both.
- **A reviewer who doesn't read.** Brigalow shows them what matters, but can't make them look.
- **A clever script the checks don't recognise.** Clean means nothing bad was seen.
- **What a program really does.** Nobody can read a finished program, and Brigalow can't run one. It shows a reviewer what it can, but the decision rests on where the file came from.
- **The files inside an installer.** Brigalow scans them for malware, but doesn't list what they do, and signing the installer doesn't sign them.
- **The rest of an Office file.** Brigalow checks and signs macros and forms, not cells, text or pictures. If a macro takes a command from a cell, someone can change that cell without breaking the signature.
- **Someone who controls the server.** They could ask the HSM to sign things until they're stopped. They couldn't take the key away.
- **Computers that don't enforce signing.** Those are Windows and Office settings, covered in the *Administrator Guide*. For programs, only App Control does it. Without it, Windows runs unsigned and altered programs.

# Principles

| Principle | What it means here |
|---|---|
| **Fail closed** | A missing, late, mismatched or incomplete check never leads to a signature. There's no fallback to a weaker key |
| **Two people for a risky file** | Whoever sends a file can't approve it. Key custodians can't upload or approve. Nobody can change their own access. One person is enough for some other things: a custodian for keys, an administrator or project administrator for policies, and an administrator for API tokens and other people's access. A site can ask for a second person for policies and keys, which is off by default (*Administrator Guide*, guide 1). Every administrator gets an email when a key is activated, a policy or token is made, or someone becomes an approver or administrator |
| **Evidence, then decision** | The sandbox rates what it finds, before the script runs. Brigalow turns those ratings into sign, review or block, and checks the report belongs to this file |
| **Least privilege** | Brigalow's Azure identity can read and sign with keys, fetch its images, start and delete sandboxes, and add audit entries. If you turn on email, it can send from one mailbox. It can't change, copy or delete keys |
| **Nothing sent is trusted** | Every request is checked again on the server, whatever the page showed |
| **Leave a trail** | An action in Brigalow's database and its audit entry are saved together, or not at all. What the vault does is recorded straight after |
| **No hidden powers** | There's no key export, no approve-all, and no override |

# What's worth protecting

| Asset | Why it matters | Where it is |
|---|---|---|
| Signing key | Whoever can use it can sign as your organisation | Key Vault HSM |
| The right to ask for a signature | Accounts, approvals and policies are ways to use the key | Entra ID and the database |
| Audit log | You need it to work out what happened | Database, and your SIEM |
| Uploaded files | They can reveal server names and how you work. An Office file can contain anything that was in the document | Database |
| Certificates your computers trust | Whoever adds one can have their own files trusted | Group Policy or Intune |

# Where trust changes

![Trust boundaries](diagrams/boundaries.png)

| Boundary | What crosses it | How it's controlled |
|---|---|---|
| **B1** Build machines to Brigalow | Files or fingerprints, and an identity | Short-lived identity from the build system, checked against exact rules. Or an API token tied to one project and policy |
| **B2** Browsers to Brigalow | Pages, uploads and decisions | HTTPS, session cookies, a check that each change came from our own page, and no code from other sites |
| **B3** Brigalow to the HSM | Fingerprints to sign | Managed identity that can read keys and sign, and nothing else. Every signature is checked before it's used |
| **B4** Brigalow to the database | Everything it stores | Encrypted connection. A login that can't change or delete audit entries. The database also refuses a query for the wrong organisation, which guards against mistakes in our code |
| **B5** Brigalow to timestamps, SIEM, gates, email and threat feeds | Fingerprints, audit entries, small signed messages, emails. Threat lists come back | HTTPS or TLS with a checked certificate. No redirects. Addresses come only from the operator |
| **B6** Operators to Brigalow | Settings, database changes | A separate database login that never reaches the website |
| **B7** Brigalow to the sandbox | One uploaded file, and a report coming back | The sandbox is treated as hostile. See section 6 |

# What could go wrong

The last column names the automated test for each threat, where there is one. GitHub's computers run the full set before a change is accepted. `docs/acceptance-tests.md` in the source says what each one checks. Search the source for its number to find the test itself. A test may cover several, so `at_apr_01_02_03` covers AT-APR-01 to AT-APR-03.

| Threat | Control | What's left | Test |
|---|---|---|---|
| Someone steals a key from a computer | Keys never leave the HSM, and there's no export | Nothing to steal | AT-KEY-03, with a software HSM. Azure's keys are checked when Brigalow starts |
| Someone approves their own upload | The author is excluded in the core rules, not only on the page | Two people working together, or one person with two accounts | AT-APR-02 |
| Somebody uses **It was a mistake** to get a rejected file signed | It never opens the request again. The file has to be sent again, is checked again, and a reviewer decides. Only whoever rejected it can say so, and has to say why. The next reviewer and the audit log have that. If somebody else rejected it too, the next reviewer sees that one instead | A reviewer who works with the author can approve it then, as they could have at first | AT-APR-07 |
| Two colleagues approve each other's scripts without reading them | Each decision is kept with the person and the time. **Who approves whom** shows auditors and administrators how often each pair does, in both directions, and how fast. A policy can need two approvals, or name its reviewers | Nothing can make somebody read. In a small team, the same numbers are normal, so a person has to judge them | AT-AUD-05 |
| An administrator makes a friend an approver for ten minutes, and takes it back | Both changes are in the audit log. The file's page and the spreadsheet say that the approver only had the role for a moment, how long, and who changed it | It doesn't stop them, and it only knows roles given in Brigalow. For a group, look in Entra ID's audit log. After a week, a role counts as ordinary | AT-AUD-07 |
| Somebody changes a spreadsheet before an auditor gets it | Brigalow writes the SHA-256 of every spreadsheet and report it makes in the audit log, with who downloaded it. An auditor searches for the fingerprint of the file they have. A changed one isn't there. If the entry can't be written, there's no complete download | It has to be checked. A genuine list can be old, or a search that leaves something out: the entry has the time, and the auditor can download their own | AT-AUD-06 |
| Somebody swaps the signing certificate while a key is being set up, or uses a custodian's session to put in their own | It has to be for the key in the vault, and from an authority that the operator put in the settings. Only the certificate that somebody was looking at can be activated. The log has each one's name, issuer and fingerprint, and all administrators and custodians get an email. Only issuers that lead to the known root are kept | Whoever controls that authority can issue one with any name. A new policy is still needed before anything uses the key | AT-KEY-10 |
| Someone deletes files to hide what they did | Only administrators can choose a period. It starts 24 hours later, every administrator is emailed, and it's logged. The database refuses to erase a file early, and the audit log and the file's record stay | The contents are gone once the period ends. Backups have them for a few more days | AT-RET-01 to 03 |
| Someone approves a script they wrote, by having a build send it | The page tells the reviewer that a build sent it, so Brigalow doesn't know who wrote it. It shows the repository, branch and commit, so they can look there. The log has those, the build's identity and the approver | They can still do it. Have the branch need a second person's approval, or name reviewers who can't change the repository | AT-ID-11 |
| Someone types another team's repository or commit, so that a file looks as if it came from there | Only what the build system signed is shown under **Where it came from**, and a commit's link only goes to that build system. A person or an API token never gets that box. What they type is shown as theirs | A build that's trusted can still change a file before it sends it, so the commit isn't proof of what's in it. The team also chooses the names of its workflows and environments | AT-ID-11 |
| An administrator locks out the others, so nobody hears what they do next | Every administrator is emailed when one is blocked or loses the role, including the one it happened to. The log and the SIEM have it too | Only where email is set up. If roles come from Entra ID groups, changes to those groups are in Entra ID's log | AT-MAIL-05 |
| An administrator gives themselves more power | Nobody can change their own access. Custodian comes only from Entra ID. Changes made in Brigalow are logged and sign the person out. API tokens they made stop with their Administrator role. Every administrator is emailed when someone is made an approver or administrator | Someone who controls two accounts can still do it, but not quietly. So can someone who manages the groups in Entra ID. Group changes are in Entra ID's log, not Brigalow's | AT-USR-01 |
| Someone who's been taken out of the reviewers' group goes on approving | Brigalow asks the sign-in service again before a decision, unless it answered in the last five minutes. Without an answer, nothing is saved | Microsoft can take a few minutes to notice. They can read until their session ends. Block them to stop everything at once | AT-ID-08 |
| Someone approves a file that needs two approvals, then loses their role before the second | Their approval stops counting if they're blocked, weren't an approver at their last sign-in, or haven't been confirmed for 12 hours | Until then it counts, if they were only removed in Entra ID and haven't signed in since. Block them in Brigalow too | AT-APR-06 |
| Whoever runs the server loosens a rule for a minute, such as what's signed without a person, then puts it back | Each time Brigalow starts with different rules, the audit log and the SIEM get an entry that says what they were and what they are | It doesn't stop them. Someone who can change the server could also run other software | AT-AUD-03 |
| A script writes hundreds of files, so the reviewer won't notice that it also connects to something | Every program and connection is listed. Files are listed 20 to a folder and then counted, so one somewhere else still shows | A reviewer still has to read the code | Unit tests in every build |
| Someone gives a file a name that reads like a message from Brigalow, or like a web address | Every email's subject starts with Brigalow's own words, and names in emails can't turn into links | The name is still shown | Unit tests in every build |
| Someone sends a harmful script again after it was stopped, with a small change or another name | The same file is blocked. One with all of its code goes to a person, who sees the reason it was stopped. An administrator, auditor or reviewer can look for the harmful lines in everything that's been signed | Someone who rewrites the code. It's a reminder for reviewers, not a wall | AT-VER-01 |
| An administrator lets people use a file again that a threat list named | Only once the list has taken the entry out, with a reason, and with the sign-in service asked again. The audit log has each file, and everyone who has one gets an email. If the list names it again, it's blocked again | An entry can go because an attacker moved on, so the administrator has to ask | AT-INTEL-01 |
| Someone changes a module or script that an approved script uses. The change looks harmless by itself, such as another folder's name, but the approved script deletes that folder | A changed file goes to a person if an approved script in the same project has its name written in it, or loads a manifest that does. Whoever reviews a script sees which signed files with those names nobody has read | A name that's put together as the script runs, or a module that PowerShell finds by itself with no `Import-Module`. Once Brigalow has deleted its copies, it misses settings files, and modules that only a manifest names. And a signature doesn't cover a file's name. Someone who can change files where the script runs can rename another signed file or put back an older one, so limit who can. Or have people read every script (SOP 22) | AT-SCR-29 |
| Someone gets an old version with a known weakness signed again | Under its own name, it goes to a person, who's told that a newer version replaced it. Under another name it can be signed without one, so `Get-SigningReport.ps1` compares names too. The old signed copy still runs wherever it is | A reviewer who approves it anyway. Stop the old version with SOP 4, and then it can't be signed at all. A build that sends its own old file isn't asked, if the newer one came from somebody else | AT-VER-01 |
| One account sends so much that nobody else gets anything signed | 50 files being checked at once, 5 GB a day, and a place near the top of the reviewers' list for everyone. One email a minute at most, with up to 50 files in it | Reviewers still have to work through what one person sent, or block them | AT-VER-01, AT-OPS-02 |
| Someone withdraws a request to hide what they tried | Withdrawing deletes nothing. The file, the approvals it had, the time and the reason stay, and the audit log and the SIEM have an entry. Only the person who sent it can do it | Nobody is emailed. Watch for `request.withdrawn` | AT-APR-08 |
| Someone approves a file, and turns out to be an attacker | Blocking them stops the approval counting, if the file isn't signed yet | A file that's already signed. Stop it with SOP 4 | AT-GATE-01 |
| Someone who's been blocked keeps working | Every request checks for a block. Blocking ends sessions and API tokens | We've found none in our own tests | AT-USR-01 |
| Reviewers wave things through | They see the findings, the author, and the code or whatever else Brigalow can read. There's no approve-all. Rejecting needs a reason | A careless reviewer | AT-SCR-03, AT-SCR-07 |
| Someone poses as a colleague with a similar name | Sign-in names are shown beside shared names. Hidden characters are removed. Names never decide anything | A reviewer who only reads the name | AT-ID-05 |
| A dangerous finding is hidden among hundreds of small ones | The most serious are always kept and shown first | We've found none in our own tests | AT-SCR-08 |
| A script behaves itself in the sandbox | Clean behaviour isn't enough. Every command must be on a list of harmless ones, and the script has to be written in plain PowerShell, or a person decides | A trick we haven't thought of | AT-SCR-06, AT-SCR-13, AT-SCR-18 and AT-SCR-19 |
| A script that only reads collects details about computers and people | It can print them, but saving or sending them needs a person. Windows commands need one too, unless you choose to trust 40 that only read | Whoever runs the script can see what they could already see | AT-SCR-17 |
| A script attacks the sandbox | No way out, no Azure identity, no rights, one use, then deleted | A flaw in Azure's container isolation | AT-SCR-06, and a probe on Azure |
| A fake or replayed scan result | Each report is tied to one upload by a random number and the file's fingerprint. Scanning finishes before the script runs | A file that takes over the scanner itself could fake a clean report | AT-SCR-05 |
| Someone goes around the checks and asks for a signature directly | The portal's key refuses anything that didn't come through the portal | An administrator, alone, if a key for bare fingerprints is active: they can make a policy that skips approval. It's a different key | AT-SCR-04 |
| A hostile website open in a reviewer's browser | It can't put Brigalow in a frame, send a form for them, read a page, load its files or keep hold of a window it opened. Browsers remember for a year to use only HTTPS for this address | A convincing copy of the sign-in page. Your sign-in service's own protections apply | AT-WEB-01 |
| A stolen session, or an unlocked computer | Secure cookies, one hour at most, a lock after 15 minutes without use, and pages that can't run outside code | A session used on the person's own computer | AT-WEB-01 |
| Someone pretends to be a trusted build pipeline | The build system signs each identity. It has to match the exact project, its permanent number, the branch and more, and it lasts minutes | Anyone who can change that branch can send files, which still go through the checks. Protect the branch. GitHub and GitLab say whether there's any protection, and a rule can ask for that. Nothing says what the protection is, and Azure DevOps says nothing at all. Azure DevOps identities could also be reused by any service the pipeline sends one to | AT-ID-02, AT-ID-06, AT-ID-07, AT-ID-12, AT-SCR-11 |
| A stolen build token | Tied to one project and policy, 30 days at most, and can be revoked. Using it after that is recorded | Until it's revoked, it can submit files, which still go through the checks. The audit log has the address each request came from, if your site is set up for that. Compare what it received with your build system's own runs (SOP 27) | AT-SCR-09, AT-TEN-01 |
| An administrator who leaves had prepared a way back, such as a role for a second account | Blocking them stops their sessions and tokens at once. The audit log has every role they gave, and every administrator was emailed about new approvers and administrators | Brigalow can't see roles in Azure, owners of groups in Entra ID or who can change a repository. SOP 26 lists what to check | AT-USR-01, AT-MAIL-05 |
| Something stands in for Brigalow, and gives a build a different script | `Send-ForSigning.ps1` only uses HTTPS, and compares each signed copy with what it sent. A different one isn't saved, and the run stops | Office files can't be compared. Someone who can change the build can take the check out, so protect the pipeline's file, and check signatures where scripts run | AT-FLD-08 |
| Someone fills the audit log with refused pipelines | Only ones Brigalow can identify are recorded, once an hour each and 50 an hour in all | They could use up the 50 to hide a later refusal. One entry says there were more | AT-SCR-12 |
| Someone changes a waiting request in the database so it's signed without a reviewer, or for another file | Before signing, Brigalow checks the policy, the decisions and the uploaded file, which the website's database login can't rewrite | **Someone who can write to the database can still add an approval or a request of their own,** or change a request that sent only a fingerprint. Protect the database like the signing server, and compare the SIEM's copy of the audit log | AT-SCR-25 |
| Someone reads the database, or a backup of it | The signing key isn't in it. API tokens and sign-in sessions are kept only as fingerprints, so they can't be used. Azure encrypts the database and its backups | **Every uploaded file is there as it was sent,** with people's names, sign-in names and the audit log. Look after a backup as you would the scripts, and never leave a password in one | AT-ID-01 |
| Someone hides code from a reviewer with letters that look like others, or can't be seen | Names in code with such a letter need a person. So does any invisible character we know of, including ones that only change how others are drawn, and any unusual space. Each is shown by its code, and code is always shown in the order it's read | Look-alike text in quotes or comments, which doesn't change what runs | AT-SCR-24 |
| Someone edits the audit log | The database login can't. Entries are chained. A copy goes to the SIEM | A database owner could rewrite it all. The SIEM's copy would show that | AT-AUD-01, AT-AUD-02 |
| Audit entries don't reach the SIEM | Brigalow keeps its place, tries again, and shows the problem | Syslog doesn't confirm arrival | AT-SIEM-01 |
| Someone in another organisation sees your data | Every record has an owner, checked in the database as well as in the code | We've found none in our own tests | AT-TEN-01 |
| Someone in one team reads another team's files | People can have roles in one project only. The database limits each request to those projects, and a request that doesn't say who's asking gets nothing. The tests ask for every address, email and table as one team, and compare the answers with a site that never had the other | **Somebody with a role for the whole organisation still sees everything,** and so does anybody who's in a group that gives one, from their first sign-in. Everybody can find out that an identical file exists elsewhere, by trying to stop their own copy, and that it was stopped. The SIEM, webhooks and whoever runs the server hear about every team. Names of projects, keys and policies are kept apart by the program, and not by the database | AT-TEAM-01 to 13, AT-TEN-02 to 06 |
| Someone approves a file through an email, or tricks a reviewer with a fake one | Emails only link to the file's page, which needs a sign-in. No link decides anything | A convincing fake. The *User Guide* says how to check | AT-MAIL-01 |
| Brigalow's identity sends email as someone else | Exchange limits it to one mailbox, even when the mailbox is in another tenant | An administrator who grants more than the guide says | Checked by hand |
| A threat feed is wrong, hostile or down | A feed can only make results stricter, never get a file signed. Its text is limited and cleaned | A wrong entry blocks good files until an operator ignores it | AT-INTEL-01 |
| A file is found to be harmful after it's signed | Signed files are compared again when a list changes. A match stops downloads and tells administrators | Copies already on computers still run | AT-INTEL-01 |
| An Office file shows a reviewer one thing and runs another | Brigalow rebuilds the macros from the code it showed, and leaves out the compiled copy and old signatures. It refuses a file that could be read two ways, and points out hidden modules and links to other files | Someone could add a compiled copy after signing. In our test, Office 2024 ignored it whenever it checked signatures, but ran it when all macros were allowed. Forms are signed whole, but the reviewer sees only the plain English text Brigalow finds in them | AT-MAC-01, AT-MAC-02 |
| A macro does harm that no check sees | A person has to approve every macro, whatever the checks say | A reviewer's mistake | AT-MAC-01 |
| A signed macro takes its orders from a cell | The page and the guide tell reviewers that cells aren't signed, and to ask why the code uses them | A reviewer who doesn't notice | None. It relies on the reviewer |
| A damaged or huge Office file stops Brigalow working | Limits on its size once unpacked, on its parts and on its code. Every build also feeds damaged files to the code that reads them | A flaw in the code that reads Office files. It runs in Brigalow itself, not in the sandbox | Fuzz test in every build |
| Someone uploads programs or installers that take an hour to read, to slow Brigalow down for everyone | Limits on how much is in one, and each part is looked for once. The slowest we could build takes under a second | A shape we haven't thought of | AT-PRG-05 |
| A harmful program or installer is signed | Nobody can read one, so a person approves every one, whatever the checks say. The uploader has to say where it came from, and that's recorded. The malware scan covers the whole file | A reviewer who doesn't check where it came from | AT-PRG-02 |
| A program borrows a well-known maker's name | An unsigned file that names one is pointed out. A file that's already signed is refused, so Brigalow never replaces a maker's signature | A name that isn't on our short list | AT-PRG-02 |
| An installer does something its reviewer didn't expect | They see every command and script it runs, and what it changes. Hidden commands, downloading and running code, and changes to Defender are blocked | The programs inside it. Brigalow doesn't read those | AT-PRG-03 |
| Files inside a signed installer are swapped | The signature covers their names, sizes and times as well as what's in them | We've found none in our own tests | AT-PRG-01 |
| Someone alters a signed program or installer | The signature no longer matches, and App Control blocks it | Without App Control, Windows runs an altered program | AT-PRG-01, and the Windows test |
| A damaged program or installer is built to take over Brigalow, or stop it | The code that reads them is safe Rust, checks every number before using it and stops at fixed limits. Each one is checked on its own. Every build feeds that code damaged files | A flaw nobody has found. It runs in Brigalow itself, not in the sandbox | Fuzz test in every build |
| Someone starts thousands of sign-ins without an account, so nobody else can sign in | The oldest unfinished one is given up when there are 20,000, never the new one | They can still push out somebody who takes long enough. For half a minute, that takes about 700 requests a second, and for two minutes about 170. Limit which networks can open the site | AT-ID-09 |
| Somebody gives you a changed copy of Brigalow to install | The guide has you check every file against a list of checksums, and compare one code with whoever supplies it. The Linux images start from exact versions, and so do PowerShell and the database tools | Only if you check. System packages are the newest on the day you build. Windows' own image for the second sandbox isn't an exact version | AT-DEP-01 |
| Too many requests | Limits per person and token, on size, and on how much runs at once | A large attack on the network itself | AT-OPS-02 |
| Secrets end up in logs | Secrets come from Key Vault, files or the environment, and are hidden in messages | Secrets people put in their own files | AT-OPS-01 |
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

The usual sandbox runs Linux, so a script that only does harm on Windows can look quiet there. That's why a quiet run never leads to a signature by itself.

**A second sandbox can try scripts on Windows.** It's off until you turn it on. It's sealed in the same way: a new container each time, no network, no Azure identity, and an ordinary user who can't reach the program that's watching. It clears a command only if the code rules already say that command does no more than read, and it really ran. It sees less than the Linux one, because Windows doesn't let a container trace everything. A script can also tell that it's being watched, so a quiet run there doesn't clear anything else either.

**A script signed without a person has been checked, not read.** The check reads only a plain part of PowerShell and sends everything else to a reviewer. On 25 and 26 December 2026 we made five separate attempts to get past it. The first two found about 25 ways, and we rebuilt the check because of them. In the rebuilt one, the third found three more and the fourth found one. The fifth found two less serious kinds: codes that give orders to the window, and settings that outlive the script. It found no way to run other code, change a file or reach another computer. On 29 December we tried again, and found four more ways to get a script signed that should have gone to a person. One was a name with a letter that only looks like an ordinary one. All of them are fixed, and the tricks are now tests that run on every change. All the attempts were our own, with AI tools, and someone determined on the inside may still find another. An independent security test should include this.

**When the rules improve, old signatures are checked too.** Each day, Brigalow looks again at the signed files it still keeps. A script it signed by itself that would now go to a person is given to one. Anything harmful can't be downloaded any more.

**We recommend having a person read every script at first,** until someone outside your team has tested Brigalow. It's one setting, `--without-review nothing`, and the setup steps include it. The *Administrator Guide* explains the choice.

**Office files, programs and installers are never run or opened.** The sandbox only scans them for malware. Brigalow's own server reads them, and a person decides unless the checks block the file. That means the server handles hostile files, so the code that reads them is kept small, has fixed limits and is tested with damaged files in every build.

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

These block an installer:

- a match with known malware or a threat list, as for scripts
- a command that starts PowerShell with hidden text
- a command that downloads code and runs it
- tools often misused to load malware, such as `mshta` and `certutil`
- changing Microsoft Defender settings
- making Windows start a different program in place of another
- names of password-stealing tools

A program or library is blocked only by known malware or a threat list. Anything else Brigalow notices goes to the reviewer, because text inside a program may only be a message.

# Identity and access

![Signing in](diagrams/signin.png)

- **Sign-in** uses OpenID Connect with PKCE through your identity provider. Brigalow never sees a password.
- **Each answer is checked:** its signature, who issued it, who it's for, when it expires, and that this browser asked for it.
- **People are identified by their permanent ID,** not their name or email address, which can change or be reused. A change is in the audit log. Emails go only to whoever signed in with an address last, so somebody who gets a leaver's address doesn't get the leaver's mail.
- **Sessions** last an hour at most. The token is stored only as a hash, and that record is deleted 30 days after the session ends. The audit log still says who signed in.
- **Changing or blocking someone** ends their sessions at the same moment.
- **Somebody can have a role in one project only.** The database itself leaves out every other project's files for them, so a page that forgot to check would show nothing. Whatever isn't theirs gives the same answer as something that never existed. A role for the whole organisation is wider and wins, so an administrator has to take it away. **Users** lists everybody who still sees everything and has signed in. Beside them are the groups that give such a role, because everybody else in one sees the same from their first sign-in, and Brigalow can't know who that is. Somebody who leaves such a group keeps what it gave until their session ends, within an hour, unless an administrator signs them out.
- **Before a decision, or anything that gives someone more,** the identity provider is asked again if it hasn't answered in the last five minutes. The action itself refuses without that answer, however the request is written. The API's routes for keys, policies and API tokens are the exception, because the installation needs them.
- **Multi-factor authentication** is up to Entra ID. Require it there.

The full table of roles is in the *Administrator Guide*, guide 1.

## Command-line sign-in

This is off unless you turn it on. It lets someone already signed in to the Azure CLI use Brigalow with the same roles. Anyone who controls that person's unlocked computer could do the same.

The installation needs it, to make the first policies before anyone has a role. After that, keys, policies and people all have pages of their own. A decision made this way needs a sign-in from the last five minutes.

# Keys, secrets and cryptography

| Item | What we use |
|---|---|
| The portal's signing key | RSA 3072-bit, made in Azure Key Vault Premium's HSM, non-exportable |
| Fingerprints | SHA-256 |
| Signature format | Microsoft Authenticode, in CMS (PKCS #7), for scripts, programs and installers. Installers also get `MsiDigitalSignatureEx`, which covers the names, sizes and times of what's inside. Office macros use Microsoft's V3 macro signature |
| Timestamps | RFC 3161, from up to four services. Each one's certificate is pinned. An answer that doesn't fit is never used, and the audit log names the service |
| Connections | HTTPS or TLS with certificate checking, with three exceptions inside Azure. HTTPS from browsers ends at Azure's own front door for the site, which passes requests on to Brigalow over plain HTTP. Files go to the sandbox over plain HTTP, and only Brigalow's own network can reach it. Set-up jobs encrypt their connection to the database, but don't check its certificate |
| Audit chain | SHA-256 over a standard form of each entry (RFC 8785) |

Brigalow doesn't contain any home-made cryptography. It uses published Rust libraries and the HSM.

| Secret | Where it's kept | Who can read it |
|---|---|---|
| Signing key | HSM | Nobody |
| Database password for the website | Key Vault | Brigalow, and database set-up jobs |
| Database owner's password | Key Vault | Database set-up jobs only. The website can't |
| Password for fetching the sandbox image. It can fetch that one image and nothing else | Key Vault | Brigalow |
| Threat feed passwords | Key Vault. Brigalow reads one each time it updates that list, and keeps no copy | Brigalow |
| The webhook's key | Key Vault. Brigalow reads it for each event, and keeps no copy. The system that gets the events has it too | Brigalow |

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
| The controls in section 5 | More than 300 automated tests, against a real database, a software HSM and a test identity provider. All of them have to pass before a change is accepted |
| The whole flow | On 24 December 2026, we used the live Azure test site with five test accounts, from five Windows Server 2025 computers in one domain, to upload, review, reject, sign, share and run files. Each account could do only its own job, and a blocked one couldn't get back in. We ran the accounts ourselves, mostly with scripts |
| The sandbox's network | A script on the live test site tried Azure's DNS and metadata services and the internet. Nothing got through |
| Restoring the database | A real restore on Azure. Every audit entry was there |
| Script signatures | Checked with OpenSSL and `osslsigncode`, which are independent of Brigalow, and on Windows PowerShell 5.1 |
| Program and installer signatures | `osslsigncode` accepts them and works out the same fingerprints, including for the real 7-Zip installer and programs. A test in every build repeats this with sample files. Signed ones also ran on Windows |
| Reading programs and installers | Every build feeds deliberately damaged ones to the code that reads them |
| App Control and `AllSigned` | On Windows Server 2025. The next section has the results |
| Changing signed files | We changed signed scripts in more than ten ways on Windows 11. None with different code ran. We also changed a program and an installer in five ways. Windows noticed all but one, data added inside the program's signature, and a Windows setting catches that |
| Audit log | Verified on the live test site. An edited copy was refused |
| SIEM delivery | To Microsoft Sentinel. All 431 entries arrived with the same fingerprints |
| Email | A real review email, sent from a Microsoft 365 mailbox in another tenant without a password. The reviewer received it |
| Source code | An AI-assisted review on 12 November 2026. It found one problem, now fixed. The script portal, Azure signing, command-line sign-in, user pages, SIEM feeds, email, threat lists, Office macros, and programs and installers were added after that and weren't part of it |
| Signed macros | Opened in Excel, Word and PowerPoint 2024 on 24 December 2026, with the strictest settings on. Signed files ran, and unsigned, altered and untrusted ones didn't. A form in a signed workbook was shown and used. Excel in Microsoft 365 Apps gave the same results on Windows 11. Excel and PowerPoint there ran unsigned add-ins that were already installed, until we set the policy that stops them |
| Reading Office files | Brigalow works out the same fingerprint as Microsoft's own tool for four files made in Office 2024. We fed it 15,015 deliberately damaged files on 23 December 2026 with no failures, and every build repeats a shorter run |
| Known flaws in Rust components | Checked in every build |
| Secrets in the source code | Scanned before every change to the main version |

## What Windows did

| File | `AllSigned` by Group Policy | `AllSigned` and App Control |
|---|---|---|
| Signed script | Runs | Runs |
| Unsigned or altered script | Refused | Refused |
| Unsigned script, started with `-ExecutionPolicy Bypass` | Refused | Refused |
| Unsigned text, piped into PowerShell | **Runs, with full access** | Runs, but restricted |
| Signed program | Runs | Runs |
| Unsigned program, or a signed one that's been altered | **Runs** | Blocked |
| Signed installer, run by an administrator | Not tested | Installs |
| Unsigned installer, or a signed one that's been altered | Not tested | Refused, error 1625 |

- **Windows doesn't check a program's signature by itself.** Without App Control, signing a program changes nothing about what can run.
- **PowerShell 7 ignores the Windows PowerShell setting,** and needs its own. On Windows 11 it ran unsigned scripts until we set that. Use 7.6, because 7.7.1 refused signed scripts as well.
- **Set `AllSigned` by Group Policy.** When it's set on the computer itself, `-ExecutionPolicy Bypass` gets past it.

![Windows runs the signed script and refuses the unsigned one, even with Bypass](../proof/windows-lab/scripts-user.png)

![App Control stops an unsigned program](../proof/windows-lab/app-control-stops-unsigned.png)

The *Test Evidence* document has the full results and more pictures.

## Not tested

| What | Why it matters |
|---|---|
| **A penetration test by an outside company** | Someone who didn't build it will find things we didn't |
| **An independent review of the script portal** | It's the newest and most exposed part |
| Signed macros in Word and in PowerPoint presentations in Microsoft 365 Apps, in 32-bit Office, and in versions before 2024 | They may behave differently. SOP 19 has the test |
| App Control sent by Group Policy or Intune | We loaded a test policy on each computer. A real one needs its own design, and time in audit mode |
| Other makers' software, signed and run on Windows | We wrote the program and installers we ran there |
| Splunk, syslog and HTTPS feeds with real products | We used a stand-in |
| A real feed of harmful files and addresses | We used a stand-in, including outages and wrong answers. MITRE ATT&CK is connected for real, but has no files or addresses |
| Teams in a real organisation | We've tried them with made-up people and our own test sign-in service. The options for groups and for more projects in the Azure tool haven't been tried in Azure |
| Heavy use by many people at once | We've tested size and limits, and one person sending 120 files. We haven't tested hundreds of users |
| The production design in the *Azure Deployment Guide* | The Azure tool has options for most of it, and nobody has deployed them yet |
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
| **Trustworthy software** (PRO-07). Only verified and authorised software runs | Checks each script, macro, program or installer you send it, records who authorised it, and signs it so Windows can tell | Turn on App Control, which is what stops everything else. `AllSigned` covers scripts only. Keep a register of exceptions with end dates |
| **Trustworthy software** (PRO-07). ASD's transition guide says arrangements for trusted macro publishers can be evidence | Has a person read every macro, then signs it with Microsoft's V3 signature. Office 2024 and Excel in Microsoft 365 Apps accept it | Set Office to run only macros and add-ins from trusted publishers, and turn macros off for people who don't need them |
| **Trustworthy software** (PRO-07). Administrative tools are limited to an approved set and known places | Gives you an approved set of administrative scripts | Limit where they run, and who can run them |
| **Cyber supply chain security** (PRO-16). Software is checked before use | Scans each file and compares it with threat lists. Runs scripts in a sandbox. Records where each program or installer came from, and has a person check it | Check the supplier. Brigalow can't tell you what a program does. Cover software it doesn't take, such as drivers and `.msix` packages |
| **Centralised event logging** (DET-01). Logs are protected, and sent to a central store | Its own log is add-only and chained, and goes to your SIEM | Protect that store, and collect your other logs |
| **Secure administration** (PRO-05). Administrative changes are recorded | Records changes made in Brigalow to people's access, projects, policies and keys | Record changes to your Entra ID groups, and what scripts change on your computers |
| **Identity, credential and access management** (PRO-13). Passwords left in code are found | Spots one common way of writing a password in a script, and sends it to a reviewer | Use a proper secret scanner on your scripts and everything else |

**What it doesn't cover.** Watching what runs on computers, patterns in how people get access (DET-04), computer settings (PRO-04), which include Office's macro settings, and the rest of ASD Essentials.

## If you still report on the Essential Eight

[ASD's transition guide](https://www.cyber.gov.au/publication/transitioning-from-the-essential-eight) says to keep meeting any obligation that asks for the Essential Eight. Old maturity levels don't turn into new ratings, but you can use evidence again if it's current.

| Requirement | Level | What Brigalow does | What you still do |
|---|---|---|---|
| Application control limits programs, libraries, installers and scripts to an approved set | 1 to 3 | Signs only files that passed the checks or a reviewer, with a certificate your rules can name | Turn on App Control or AppLocker, and write rules for everything else you run |
| PowerShell uses Constrained Language Mode | 3 | Signed scripts run with full access under App Control, and others are restricted | Enforce App Control |
| PowerShell events are logged centrally | 2 and 3 | Nothing. Windows makes these | Turn them on in Group Policy or Intune |
| Event logs are protected from change | 2 and 3 | Its own log is add-only and chained, and goes to your SIEM | Protect your other logs |
| Macros are checked for malicious code before they're signed | 3 | Scans each file, and a person reads every macro | Choose reviewers who read VBA |
| Only macros from a trusted publisher run, and only with a V3 signature | 3 | Makes only V3 signatures. Office 2024 and Excel in Microsoft 365 Apps accept them with the V3-only policy on | Test your version (SOP 19), then set the Office policies in the *Administrator Guide*, guide 10 |
| Macros can't call Windows directly | 2 and 3 | Points these out to the reviewer | Block them on your computers |
| Macros are off for people who don't need them, blocked in files from the internet and scanned by antivirus, and people can't change the settings | 1 to 3 | Nothing. These are settings on your computers | Set them in Group Policy or Intune |

## Evidence for an assessor

| Evidence | Where it comes from |
|---|---|
| What was signed, blocked or rejected, who decided and why | The audit log, downloaded for Excel |
| That those records haven't been changed | The audit log downloaded as evidence and verified (SOP 13), then compared with an earlier checkpoint or your SIEM's copy. Without that comparison, a database owner could have rewritten all of it |
| Regular reviews and tests | Your records from SOPs 5, 10, 13 and 15 |
| How Brigalow relates to each ISM control, a hardening guide and the rest of what an assessor asks for | `docs/assurance` in the source |
| Where each program came from | The audit log, and the file's page in Brigalow |
| Unapproved scripts, macros and programs not running | Your own test on a computer. Brigalow can't show this |

# What you need to do

Brigalow is one part of the protection. These are yours.

| Do this | Why |
|---|---|
| Require multi-factor authentication and a managed computer | An approver's account can get files signed |
| Limit who has Owner and Contributor in Azure | They can change what runs |
| Set `AllSigned` by Group Policy, not on each computer | Without it, unsigned scripts still run. Set on the computer itself, a few extra words on the command line get past it |
| Turn on App Control | It's what stops unsigned and altered programs and installers. It also restricts scripts that get past `AllSigned` |
| Consider Windows' `EnableCertPaddingCheck` setting | Without it, Windows accepts a signed program that has had data added inside its signature. The *Administrator Guide* explains it, in guide 9 |
| If you sign macros, set Office to run only those from trusted publishers | App Control and `AllSigned` don't control macros |
| Connect a SIEM and set up alerts | It's your independent copy of the log |
| Choose good threat lists, and look at matches the same day | A list is only as good as whoever runs it |
| Choose approvers who read PowerShell, and VBA if you sign macros | The review is only as good as the reviewer |
| If you sign programs, agree how approvers check where one came from | They can't read it, so that's the main thing they have to go on |
| Get a program signed before you put it in an installer | Signing the installer doesn't sign what's inside |
| Clear the download mark before you share a signed file: **Properties**, **Unblock** | Otherwise Windows asks everyone before a program runs, and people get used to clicking through warnings |
| Rebuild the sandbox image often | Its list of known malware only changes when you do |
| Tell people not to put passwords in the files they upload | Reviewers and auditors can read them, and Brigalow keeps them |
| Get an independent security review | We built this, so we aren't the right people to assess it |

# If you think something is wrong

| What happened | First step | Procedure |
|---|---|---|
| Someone may be misusing a signing key | Disable the key | SOP 9 |
| A bad file was signed | Find where it went, and stop it on computers | SOP 4 |
| An account may be compromised | Block it | SOP 3 |
| Brigalow says a request no longer matched what was uploaded and approved | Tell your security team, and keep everything as it is | SOP 24 |
| The audit log fails verification | Keep everything as it is, and compare with the SIEM | SOP 13 |
| An upload matched malware or a threat list | Look at the author's computer, and stop any copies | SOP 17 |

To report a security problem in Brigalow itself, use [GitHub's private form](https://github.com/yumaitau/brigalow/security/advisories/new). You need a GitHub account, and only the people who look after Brigalow can read it. Without one, tell whoever supplied Brigalow to you, privately. Please don't open a public issue. We'll reply within five business days.

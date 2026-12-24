# Security 5 - What could go wrong

The last column names the automated test for each threat, where there is one. We run the full set before putting a new version on the test site. The public build runs part of it.

| Threat | Control | What’s left | Test |
|----|----|----|----|
| Someone steals a key from a computer | Keys never leave the HSM, and there’s no export | Nothing to steal | AT-KEY-03, with a software HSM. Azure’s keys are checked when Brigalow starts |
| Someone approves their own upload | The author is excluded in the core rules, not only on the page | Two people working together | AT-APR-02 |
| Someone deletes files to hide what they did | Only administrators can choose a period. It starts 24 hours later, every administrator is emailed, and it’s logged. The database refuses to erase a file early, and the audit log and the file’s record stay | The contents are gone once the period ends. Backups have them for a few more days | AT-RET-01 to 03 |
| An administrator gives themselves more power | Nobody can change their own access. Custodian comes only from Entra ID. Changes made in Brigalow are logged and sign the person out | Someone who controls two accounts, or who manages the groups in Entra ID. Group changes are in Entra ID’s log, not Brigalow’s | AT-USR-01 |
| Someone who’s been blocked keeps working | Every request checks for a block. Blocking ends sessions and API tokens | None known | AT-USR-01 |
| Reviewers wave things through | They see the findings, the author, and the code or whatever else Brigalow can read. There’s no approve-all. Rejecting needs a reason | A careless reviewer | AT-SCR-03, AT-SCR-07 |
| Someone poses as a colleague with a similar name | Sign-in names are shown beside shared names. Hidden characters are removed. Names never decide anything | A reviewer who only reads the name | AT-ID-05 |
| A dangerous finding is hidden among hundreds of small ones | The most serious are always kept and shown first | None known | AT-SCR-08 |
| A script behaves itself in the sandbox | Clean behaviour isn’t enough. Every command must be on a list of harmless ones, or a person decides | Something new that looks harmless | AT-SCR-06 |
| A script attacks the sandbox | No way out, no Azure identity, no rights, one use, then deleted | A flaw in Azure’s container isolation | AT-SCR-06, and a probe on Azure |
| A fake or replayed scan result | Each report is tied to one upload by a random number and the file’s fingerprint. Scanning finishes before the script runs | A file that takes over the scanner itself could fake a clean report | AT-SCR-05 |
| Someone goes around the checks and asks for a signature directly | The portal’s key refuses anything that didn’t come through the portal | None known | AT-SCR-04 |
| A stolen session | Secure cookies, one hour at most, and pages that can’t run outside code | A session used on the person’s own computer | AT-WEB-01 |
| Someone pretends to be a trusted build pipeline | The build system signs each identity. It has to match the exact repository, its permanent number, the branch and the workflow file, and it lasts minutes | Anyone who can change that branch can send files, which still go through the checks. Protect the branch | AT-ID-02, AT-SCR-11 |
| A stolen build token | Tied to one project and policy, 30 days at most, and can be revoked | Until it’s revoked, it can submit files, which still go through the checks | AT-SCR-09, AT-TEN-01 |
| Someone edits the audit log | The database login can’t. Entries are chained. A copy goes to the SIEM | A database owner could rewrite it all. The SIEM’s copy would show that | AT-AUD-01, AT-AUD-02 |
| Audit entries don’t reach the SIEM | Brigalow keeps its place, tries again, and shows the problem | Syslog doesn’t confirm arrival | AT-SIEM-01 |
| Someone in another organisation sees your data | Every record has an owner, checked in the database as well as in the code | None known | AT-TEN-01 |
| Someone approves a file through an email, or tricks a reviewer with a fake one | Emails only link to the file’s page, which needs a sign-in. No link decides anything | A convincing fake. The *User Guide* says how to check | AT-MAIL-01 |
| Brigalow’s identity sends email as someone else | Exchange limits it to one mailbox, even when the mailbox is in another tenant | An administrator who grants more than the guide says | Checked by hand |
| A threat feed is wrong, hostile or down | A feed can only make results stricter, never get a file signed. Its text is limited and cleaned | A wrong entry blocks good files until an operator ignores it | AT-INTEL-01 |
| A file is found to be harmful after it’s signed | Signed files are compared again when a list changes. A match stops downloads and tells administrators | Copies already on computers still run | AT-INTEL-01 |
| An Office file shows a reviewer one thing and runs another | Brigalow rebuilds the macros from the code it showed, and leaves out the compiled copy and old signatures. It refuses a file that could be read two ways, and points out hidden modules and links to other files | Someone could add a compiled copy after signing. In our test, Office 2024 ignored it whenever it checked signatures, but ran it when all macros were allowed. Forms are signed whole, but the reviewer sees only the plain English text Brigalow finds in them | AT-MAC-01, AT-MAC-02 |
| A macro does harm that no check sees | A person has to approve every macro, whatever the checks say | A reviewer’s mistake | AT-MAC-01 |
| A signed macro takes its orders from a cell | The page and the guide tell reviewers that cells aren’t signed, and to ask why the code uses them | A reviewer who doesn’t notice | None. It relies on the reviewer |
| A damaged or huge Office file stops Brigalow working | Limits on its size once unpacked, on its parts and on its code. Every build also feeds damaged files to the code that reads them | A flaw in the code that reads Office files. It runs in Brigalow itself, not in the sandbox | Fuzz test in every build |
| A harmful program or installer is signed | Nobody can read one, so a person approves every one, whatever the checks say. The uploader has to say where it came from, and that’s recorded. The malware scan covers the whole file | A reviewer who doesn’t check where it came from | AT-PRG-02 |
| A program borrows a well-known maker’s name | An unsigned file that names one is pointed out. A file that’s already signed is refused, so Brigalow never replaces a maker’s signature | A name that isn’t on our short list | AT-PRG-02 |
| An installer does something its reviewer didn’t expect | They see every command and script it runs, and what it changes. Hidden commands, downloading and running code, and changes to Defender are blocked | The programs inside it. Brigalow doesn’t read those | AT-PRG-03 |
| Files inside a signed installer are swapped | The signature covers their names, sizes and times as well as what’s in them | None known | AT-PRG-01 |
| Someone alters a signed program or installer | The signature no longer matches, and App Control blocks it | Without App Control, Windows runs an altered program | AT-PRG-01, and the Windows test |
| A damaged program or installer is built to take over Brigalow, or stop it | The code that reads them is safe Rust, checks every number before using it and stops at fixed limits. Each one is checked on its own. Every build feeds that code damaged files | A flaw nobody has found. It runs in Brigalow itself, not in the sandbox | Fuzz test in every build |
| Too many requests | Limits per person and token, on size, and on how much runs at once | A large attack on the network itself | AT-OPS-02 |
| Secrets end up in logs | Secrets come from Key Vault, files or the environment, and are hidden in messages | Secrets people put in their own files | AT-OPS-01 |
| Someone steals a password from the vault | Closed to the internet. Nobody has a role that opens it, and each identity can read only its own | An Azure Owner can give themselves access. The vault’s log would show it | Checked on Azure |
| Brigalow’s Azure identity is stolen | It’s useless against the vault from outside Brigalow’s network. SOP 9 cuts it off completely | Someone who controls the server itself can use it until then | Checked on Azure |
| A component with a known flaw | Rust components are pinned and checked against a public list in every build | Flaws nobody has reported. The system packages in the images aren’t checked automatically | Build audit |

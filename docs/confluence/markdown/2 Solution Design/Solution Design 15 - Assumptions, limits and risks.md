# Solution Design 15 - Assumptions, limits and risks

## 15.1 Assumptions

- Staff have accounts in Microsoft Entra ID, protected with multi-factor authentication.
- You have a certificate authority, and can put its certificates on your computers.
- Windows and Office are set up to enforce signing. For programs and installers, that means App Control. Brigalow can’t do that part.

## 15.2 Known limits

| Limit | Effect | What to do for now |
|----|----|----|
| One copy at a time | A short interruption for upgrades | Upgrade outside busy hours |
| The usual sandbox is Linux | Windows-only commands can’t be tried, so they go to a reviewer | Expect more reviews for administration scripts, or turn on the Windows sandbox (SOP 23). It takes about six minutes a script and doesn’t see everything |
| An auditor with a role in one project can’t read the audit log | An entry doesn’t say which project it’s about | Have an auditor for the whole organisation look something up |
| Several projects for uploads haven’t been tried in Azure yet | Something may need a correction the first time | Try it on your test site first |
| Files are kept until an administrator chooses a period | Uploads build up | Agree a period with your records team, then set it (SOP 21) |
| Signed checkpoints with a Key Vault key have only been tested with a stand-in | Our Azure templates don’t set them up | Connect a SIEM |
| Malware signatures refresh only when the image is rebuilt | They can go out of date | SOP 12 |
| Not fully tested with Word and PowerPoint in Microsoft 365 Apps, or with App Control sent by Group Policy or Intune | They may behave differently | Test with yours in a pilot |
| Macros, programs and installers can’t be run in the sandbox | A person has to decide on every one | Allow time for reviews. Choose reviewers who read VBA, and agree how they’ll check where a program came from |
| Brigalow doesn’t read the files inside an installer | A reviewer can’t see what they do | Get each program signed before it goes in an installer |
| Programs and installers are checked one at a time | A large batch holds up everyone else’s uploads for a while | Upload a few at a time |
| Programs over 50 MB can’t be uploaded | They can only be signed by fingerprint, which skips the portal’s checks | Decide who may do that, and keep it to trusted build systems |
| The list of what a macro can do comes from fixed rules | It misses what they don’t know, and can’t see code that’s put together as it runs | Reviewers read all of the code, as the page says |
| A macro signature doesn’t cover cells, text or pictures | Code that takes a command from a cell can be redirected | Reviewers are told to look for it |

## 15.3 Risks

| Risk | Likelihood | Harm | Response |
|----|----|----|----|
| Reviewers approve without reading | Medium | High | Choose people who read PowerShell, and VBA if you sign macros. For programs, choose people who’ll check where each one came from. Check a sample of approvals each quarter |
| Someone with Azure Owner changes what’s running | Low | High | Make that access temporary, and alert on changes |
| A malicious file is signed | Low | High | App Control, endpoint protection and a quick response (SOP 4) |
| The certificate expires without a plan | Medium | Medium | Timestamps, and a reminder two months ahead |
| Nobody outside the project has tested its security | Certain | Unknown | Commission an independent test before you rely on it |

The likelihoods are our judgement. Replace them with your own.

## 15.4 Decisions made

| Decision | Why | Recorded in |
|----|----|----|
| Accept whole files, as an option you turn on | Checking a file needs its contents | `docs/decisions/0004` |
| Automatic signing uses an allowlist | A quiet run on Linux proves little about Windows | `docs/decisions/0004` |
| Blocks can’t be overridden | An override would become the normal way through | `docs/decisions/0004` |
| Azure Artifact Signing is optional | It has no Australian region, and its certificate changes daily | `docs/decisions/0005` |
| A person approves every macro, and compiled code is removed | Brigalow can’t run macros, and the compiled copy can differ from what was read | `docs/decisions/0006` |
| A person approves every program and installer, and the uploader says where it came from | Nobody can read a finished program, and the sandbox can’t run one | `docs/decisions/0007` |
| Files past their review date stay signed | A forgotten email mustn’t break somebody’s script. They’re listed as overdue instead | `docs/decisions/0022` |
| Roles in one project, and the database keeps to them | Large organisations have teams that may not know about each other’s work | `docs/decisions/0023` |
| Files that are already signed are refused | Signing again would put your name where the maker’s was | `docs/decisions/0007` |
| Old files are deleted only after an administrator chooses a period, and only the file goes | Records rules differ, and people still need to see why something was signed | `docs/decisions/0008` |
| Key custodian comes only from the identity provider | Running the site should never lead to the keys | `docs/threat-model.md` |

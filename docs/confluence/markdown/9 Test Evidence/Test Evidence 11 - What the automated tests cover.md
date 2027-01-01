# Test Evidence 11 - What the automated tests cover

There are more than 300. GitHub’s computers run them before a change is accepted, and all have to pass. They run against a real database, a software HSM and a test sign-in service. The list is in `docs/acceptance-tests.md` in the repository.

| Area | Examples |
|----|----|
| Checking scripts | About 1,000 short scripts and formatting files with known answers, including ones that hide what they do |
| Deciding | Nobody approves their own file. A block can’t be overridden. A rejection needs a reason |
| Signing | Signed scripts, programs and installers pass an independent checker, `osslsigncode`. Altered ones fail |
| Macros | Brigalow works out the same hash as Microsoft’s own tool for four files made in Office 2024 |
| Keys and policies | Only a custodian can change a key. Only an administrator or a project administrator can create a policy. A form with a mistake saves nothing |
| Checking signatures | `brig verify` refuses a file with code added after its signature, or hidden beside it |
| Build pipelines | Another project, branch, merge request or organisation is refused, for GitHub, GitLab and Azure DevOps |
| Reviewing | What changed since the last signed version is shown, down to one letter that looks the same. An earlier rejection is shown first |
| Restarts | Checks that were interrupted start again from the beginning. A file cut off three times fails |
| Folders | Each file has its own decision. A file being reviewed can’t be swapped. A folder that stopped part way never looks finished |
| Separation | One organisation can’t see or change another’s records |
| Deleting old files | Nothing goes before its period ends, and the website’s own login can’t change a file or erase one early |
| Audit log | Changed, removed and reordered entries are found |
| Accessibility | Every page passes the WCAG 2.2 A and AA rules that a tool can check, on a wide screen, on a narrow one and in dark colours. `docs/assurance/accessibility.md` goes through each criterion |
| Damaged files | Every build feeds deliberately damaged files to the code that reads them |

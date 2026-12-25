# Test Evidence 11 - What the automated tests cover

All 175 passed on 25 December 2026, on GitHub, which now runs them for every change. They run against a real database, a software HSM and a test sign-in service. The list is in `docs/acceptance-tests.md` in the repository.

| Area | Examples |
|----|----|
| Checking scripts | 242 short scripts with known answers, including ones that hide what they do |
| Deciding | Nobody approves their own file. A block can’t be overridden. A rejection needs a reason |
| Signing | Signed scripts, programs and installers pass an independent checker, `osslsigncode`. Altered ones fail |
| Macros | Brigalow works out the same hash as Microsoft’s own tool for four files made in Office 2024 |
| Folders | Each file has its own decision. A file being reviewed can’t be swapped. A folder that stopped part way never looks finished |
| Separation | One organisation can’t see or change another’s records |
| Deleting old files | Nothing goes before its period ends, and the website’s own login can’t change a file or erase one early |
| Audit log | Changed, removed and reordered entries are found |
| Damaged files | Every build feeds deliberately damaged files to the code that reads them |

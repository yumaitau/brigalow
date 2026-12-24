# Test Evidence 9 - What the automated tests cover

All 161 passed on 24 December 2026. They run against a real database, a software HSM and a test sign-in service. The list is in `docs/acceptance-tests.md` in the repository.

| Area | Examples |
|----|----|
| Deciding | Nobody approves their own file. A block can’t be overridden. A rejection needs a reason |
| Signing | Signed scripts, programs and installers pass an independent checker, `osslsigncode`. Altered ones fail |
| Macros | Brigalow works out the same hash as Microsoft’s own tool for four files made in Office 2024 |
| Separation | One organisation can’t see or change another’s records |
| Audit log | Changed, removed and reordered entries are found |
| Damaged files | Every build feeds deliberately damaged files to the code that reads them |

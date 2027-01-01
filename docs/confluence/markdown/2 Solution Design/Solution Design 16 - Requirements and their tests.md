# Solution Design 16 - Requirements and their tests

| Requirement | Tests |
|----|----|
| F1 Upload | AT-SCR-02, AT-SCR-08, AT-SCR-09, AT-SCR-10, AT-SCR-11, AT-SCR-12 |
| F2 Checks | AT-SCR-05, AT-SCR-06 |
| F3 Automatic signing | AT-SCR-02 |
| F4 Second person | AT-SCR-03, AT-APR-01, AT-APR-02 |
| F5 Blocks | AT-SCR-05, AT-SCR-08 |
| F6 Reasons | AT-SCR-07 |
| F7 Standard signatures | AT-SCR-01, AT-PRG-01, and the Windows results in `docs/proof` |
| F8 People | AT-USR-01. What each person can upload: AT-SCR-08, AT-MAC-03, AT-PRG-04 |
| F9 Audit log | AT-LOG-01, AT-AUD-01 |
| F10 SIEM | AT-SIEM-01, and the Azure results in `docs/proof/operations` and `docs/proof/windows-lab` |
| F11 Email | AT-MAIL-01, against a stand-in for Microsoft Graph |
| F12 Threat lists | AT-INTEL-01, against a stand-in TAXII server |
| F13 Office macros | AT-MAC-01 to AT-MAC-07, and the Office results in `docs/proof/office-macros` |
| F14 Programs and installers | AT-PRG-01 to AT-PRG-04, and the Windows results in `docs/proof/windows-lab` |
| N1 Keys can’t be copied | AT-KEY-03, with a software HSM. On Azure, Brigalow refuses to start with a key that can be exported |
| N2 Data stays in Australia | The templates refuse other regions. There’s no automated test |
| N3 Fail closed | AT-SCR-05, AT-GATE-01 |
| N4 Tamper evidence | AT-AUD-01, AT-AUD-02 |
| N5 Size | AT-SCR-08. The sandbox test, AT-SCR-06, includes a program of nearly 50 MB |
| N6, N7 Easy to use | AT-HELP-01 for the guides, and AT-A11Y-01 for every page. Whether it’s easy to use is checked by hand |

Each test is described in `docs/acceptance-tests.md` in the repository.

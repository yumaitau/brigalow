# Test Evidence 1 - The short version

**It works from start to finish.** We used Brigalow with five test accounts on five Windows computers, to upload, check, approve, sign, share and run real files. Windows ran the signed ones. With the right settings, it refused the unsigned and altered ones.

| Question | Answer | More in |
|----|----|----|
| Do signed scripts, macros, programs and installers run on Windows? | Yes | Sections 4 to 6 |
| Does Windows stop unsigned and altered ones? | Yes, once `AllSigned`, App Control and Office’s own settings are on. **Not without them** | Sections 4 to 6 |
| Can people do only their own job? | Yes | Section 3 |
| Can someone change the audit log without it showing? | Not through Brigalow. Someone with full control of the database could rewrite it, and your SIEM’s copy would show that | Section 9 |
| Does it work on Windows 11 and in PowerShell 7? | Yes, but PowerShell 7 needs its own setting, and 7.7.1 has a fault | Section 7 |
| Do signed files survive being downloaded and saved? | Downloaded, yes. **Saving a signed script in some editors can break it** | Section 7 |
| Does it run in Azure, in Australia, with the key in an HSM? | Yes | Section 10 |
| Do the automated tests pass? | Yes. There are more than 300, and all have to pass before a change is accepted | Section 11 |
| What happens when someone attacks it or gets it wrong? | We’ve done 22 rounds of this ourselves, and fixed what we found. No outside company has tested it yet. Some of it could have let a file be signed when it shouldn’t have been. Each one is listed | Section 12 |
| Has an outside company tested its security? | **No** | Section 14 |

> **Note:** **Two settings do most of the work.** Brigalow marks good files. Windows stops the others, and only after you turn on App Control and set `AllSigned` by Group Policy. Without App Control, an altered program still ran.

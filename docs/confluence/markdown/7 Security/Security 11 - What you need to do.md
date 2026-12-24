# Security 11 - What you need to do

Brigalow is one part of the protection. These are yours.

| Do this | Why |
|----|----|
| Require multi-factor authentication and a managed computer | An approver’s account can get files signed |
| Limit who has Owner and Contributor in Azure | They can change what runs |
| Set `AllSigned` by Group Policy, not on each computer | Without it, unsigned scripts still run. Set on the computer itself, a few extra words on the command line get past it |
| Turn on App Control | It’s what stops unsigned and altered programs and installers. It also restricts scripts that get past `AllSigned` |
| Consider Windows’ `EnableCertPaddingCheck` setting | Without it, Windows accepts a signed program that has had data added inside its signature. The *Administrator Guide* explains it, in guide 9 |
| If you sign macros, set Office to run only those from trusted publishers | App Control and `AllSigned` don’t control macros |
| Connect a SIEM and set up alerts | It’s your independent copy of the log |
| Choose good threat lists, and look at matches the same day | A list is only as good as whoever runs it |
| Choose approvers who read PowerShell, and VBA if you sign macros | The review is only as good as the reviewer |
| If you sign programs, agree how approvers check where one came from | They can’t read it, so that’s the main thing they have to go on |
| Get a program signed before you put it in an installer | Signing the installer doesn’t sign what’s inside |
| Clear the download mark before you share a signed file: **Properties**, **Unblock** | Otherwise Windows asks everyone before a program runs, and people get used to clicking through warnings |
| Rebuild the sandbox image often | Its list of known malware only changes when you do |
| Tell people not to put passwords in the files they upload | Reviewers and auditors can read them, and Brigalow keeps them |
| Get an independent security review | We built this, so we aren’t the right people to assess it |

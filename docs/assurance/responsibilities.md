# Who is responsible for what

A model to agree with whoever supplies Brigalow to you (ism-1569). It assumes the Azure installation, in your own subscription. **Nobody but you runs it or can see it.** The supplier has no access unless you give it.

| | Brigalow's makers | Your organisation | Microsoft |
| --- | --- | --- | --- |
| **The software** | Fix flaws in the newest version, and say what each version changes | Read the changes, and upgrade (SOP 14) | |
| **Building it** | Publish the source with its checksums, inventory and build record, and give you the code to compare | [Check it](releases.md), build the images, list and scan what's in them, and keep a build log | Run the registry |
| **Servers and network** | Templates that keep the database, vault and sandbox off the internet | Choose who can reach the site, and add a firewall if you need one | The platform and its buildings |
| **Signing key** | Never ask for it, and never make a way to export it | Decide who the key custodians are, and get the certificate | The HSM |
| **Sign-in** | Accept only genuine answers from your provider, and lock a session nobody uses | Multi-factor authentication, managed computers, and who's in which group | Entra ID |
| **People who leave** | End their sessions and API tokens when you block somebody | Block them the same day (SOP 3, and SOP 26 for an administrator). Cut off any build that was theirs (SOP 27) | |
| **What gets signed** | Checks that find risky commands, and no way to skip a required approval on an upload | Choose reviewers who can read the code, and check a sample of their approvals | |
| **What can run** | | App Control, `AllSigned`, Office policies, and Trusted Publishers | Windows checks the signatures |
| **Audit log** | Add-only, linked, and sent to your SIEM | Connect the SIEM, look at it, and set alerts | Sentinel, if you use it |
| **Backups** | Procedures that we've tried | Choose how long to keep them, and practise (SOP 15) | Make and store them |
| **Records** | Keep the record when a file is deleted | Decide how long to keep files, with your records team | |
| **Vulnerabilities** | Take reports in private, and answer within five business days | Tell us what you find, and arrange an independent test | |
| **Incidents** | Help you understand what Brigalow did | Run the response (SOPs 4, 9, 17, 24 and 27) | |
| **Authorisation** | These papers | Assess and authorise your system | Its own certifications, which don't carry over |

**Not agreed yet, so ask your supplier:** which versions get fixes and for how long, how fast a serious flaw is fixed, and who signs releases. Today, fixes go into the newest version.

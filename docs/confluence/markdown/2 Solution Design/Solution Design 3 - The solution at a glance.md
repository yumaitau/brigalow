# Solution Design 3 - The solution at a glance

![Brigalow and what it connects to](images/context.png)

*Figure 1. Brigalow and what it connects to*

1.  A person signs in with their work account and uploads a file.
2.  Brigalow starts a sealed container that scans the file for malware. If it’s a script, the container also reads it and runs it, then reports what it saw. Brigalow reads Office files, programs and installers itself.
3.  Brigalow’s rules turn all of that into one of three results: sign, review or block.
4.  If it needs review, an approver decides. Office files, programs and installers always do, unless they’re blocked.
5.  Brigalow sends the file’s fingerprint to the HSM, gets back a signature and adds it to a copy of the file.
6.  The person downloads the signed copy. Once they’re set up to, Windows and Office check it without contacting Brigalow.

## 3.1 Main ideas

**The sandbox reports, and Brigalow decides.** Scanning and rating finish before the script runs. Brigalow then turns the ratings into a result, and refuses a report that doesn’t match the file.

**Automatic signing is an allowlist.** A script is signed without a person only when every command is known to read, calculate or print, and it’s written plainly enough to follow. Anything else goes to a reviewer.

**The key only signs what came through the portal.** A key set up for the portal refuses any other request, so there’s no side door.

**What’s signed is what was read.** An Office file can hold a second, compiled copy of its macros. Brigalow removes it and signs the code the reviewer saw, along with any forms.

**For a program, where it came from matters most.** Nobody can read a finished program. So the uploader has to say where it came from, a person checks that, and both are recorded. What Brigalow can read in the file helps them decide, but proves nothing.

**Rules can’t be edited, only replaced.** Each signature records the policy that allowed it, so that record stays true.

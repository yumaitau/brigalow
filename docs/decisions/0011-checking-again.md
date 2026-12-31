# 0011: Checking signed files again

Status: accepted. Date: 26 December 2026.

## The problem

A signature lasts for years, but the check behind it is only as good as the rules and malware list on the day. On 25 and 26 December we improved the script rules several times. Each time, someone had to write a program to find out whether an older version had signed something it shouldn't have.

Threat lists already covered part of this. A signed file that a list names later can't be downloaded, and administrators are told. Malware signatures and our own rules had nothing like it.

## Decision

Every day, Brigalow looks again at the signed files it still keeps, with the rules and malware list it has now.

1. **It reads them, and never runs them.** One sandbox takes up to 100 files at once, so it costs little. It scans them all for malware, and reads the scripts. Brigalow reads Office files and programs itself, with the same rules as for a new upload. It only uses room that nobody's upload needs, and gives up if Azure is busy.
2. **It only does the work when something's newer.** Once a day it checks a few files, and finds out which rules and malware list it has now: the sandbox's, and its own rules for macros and programs. If any have changed, it checks the rest.
3. **Two things can come up:**
   - **Now blocked.** The file matches malware, or a rule that always blocks. Nobody can download it, signed or not. Administrators and whoever uploaded it get an email. Nobody can override it. It clears only if a later check finds nothing.
   - **Needs a reviewer.** Brigalow signed it by itself, and today it would go to a person. It can still be downloaded. A reviewer reads it, then says it's fine or stops it. They have to be one the project's policy allows, and can't have uploaded it, or made the token that did. One is enough, even where a new upload needs two, because the file is already signed.
4. **Stopping one is for good.** It needs a reason, which the uploader can see. Brigalow won't sign the same file again either ([decision 0012](0012-stopping-one-file.md)). If one reviewer says a file is fine and another stops it, it's stopped.
5. **An answer only covers what the reviewer was shown.** If Brigalow finds something new while they're reading, they're asked again.
6. **A check that doesn't finish never clears anything.** If it still found malware, that counts. The file is tried again within hours, with fewer others, and then alone, so one bad file can't hold up the rest.
7. **Every page, report and answer says the same.** A blocked file isn't called signed in folders, lists or to a pipeline, and Brigalow won't hand out its signature.

8. **A later check can add what the first one didn't note.** Checks before 1.102 didn't keep what a script starts. The daily look keeps that beside the first report (`starts` in the upload's record), only for scripts that need it. The first report, the decision and the signature are never changed. A reviewer can ask for it at once. Which rules read a file is kept from 1.103 on: the sandbox says which it has when it's asked, so older servers and images still work together.

## Why not more

- **Why not stop downloads for "Needs a reviewer" too?** A stricter rule can catch many harmless scripts at once. Stopping them all could halt people's work over a script nobody has a reason to doubt.
- **Why not check a file a person approved against the review rules?** They were asked about those things and said yes. Malware, and anything that's always blocked, still counts.
- **Why not run them again?** Running a script takes a sandbox to itself. Most new findings come from reading.

## Limits

- It can't reach copies already on computers. A [block list](0012-stopping-one-file.md) can stop those, one file at a time, where computers use App Control. Otherwise, take the certificate out of *Trusted Publishers*. That stops everything signed with it.
- It can't check files Brigalow has deleted.
- New malware signatures arrive only when you rebuild the sandbox image.
- A person approves every macro and program, so for those only something that's always blocked counts.

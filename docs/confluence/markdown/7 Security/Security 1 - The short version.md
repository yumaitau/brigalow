# Security 1 - The short version

Brigalow holds the authority to put your organisation’s name on a script, an Office macro, a program or an installer. If someone could misuse that, they could run anything on your computers and it would look approved. Everything in this document follows from that.

| Question | Answer |
|----|----|
| Can someone steal the signing key? | It’s made in an HSM and marked non-exportable. Brigalow can use it but can’t read it |
| Can one person get a risky file signed alone? | Not with one account: whoever sends a file can’t approve it. One person with two accounts can, and so can an approver whose build sends their own script. Section 5 has both |
| Can an administrator override a block? | No. There’s no such feature |
| Can someone hide what they did? | The audit log can’t be edited through Brigalow, and a copy goes to your SIEM |
| What if a check fails or times out? | The file isn’t signed |
| Does a signature mean a file is safe? | **No.** It means the file passed your rules, or a named person approved it. If the signature still checks out, what was signed hasn’t changed since |
| Is it certified, or tested by an outside company? | **No.** See section 9 |
| How far has it been tested? | End to end on a real Azure site, on Windows, and with automated tests. Section 9 lists what hasn’t been |

## 1.1 What Brigalow can’t protect you from

Be clear about these with anyone relying on it.

- **Two people working together.** An author and an approver who agree can get a risky file signed. The log will name them both.
- **A reviewer who doesn’t read.** Brigalow shows them what matters, but can’t make them look.
- **A clever script the checks don’t recognise.** Clean means nothing bad was seen.
- **What a program really does.** Nobody can read a finished program, and Brigalow can’t run one. It shows a reviewer what it can, but the decision rests on where the file came from.
- **The files inside an installer.** Brigalow scans them for malware, but doesn’t list what they do, and signing the installer doesn’t sign them.
- **The rest of an Office file.** Brigalow checks and signs macros and forms, not cells, text or pictures. If a macro takes a command from a cell, someone can change that cell without breaking the signature.
- **Someone who controls the server.** They could ask the HSM to sign things until they’re stopped. They couldn’t take the key away.
- **Computers that don’t enforce signing.** Those are Windows and Office settings, covered in the *Administrator Guide*. For programs, only App Control does it. Without it, Windows runs unsigned and altered programs.

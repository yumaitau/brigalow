# Demo Playbook 4 - Questions they'll ask

**Has it been tested?** Yes, from start to finish on a real Azure site. We used it with five test accounts on five Windows Server 2025 computers, to upload, review, sign, share and run scripts, a workbook, a program and an installer. All 431 log entries reached Microsoft Sentinel unchanged. We’ve also practised restoring the database. *Test Evidence* has the results.

Signed files also worked on Windows 11 and in PowerShell 7.6. Macros ran in Office 2024, and in Excel in Microsoft 365 Apps. We haven’t finished testing Word and PowerPoint there, and we haven’t tested heavy use. Nobody outside the project has tested its security yet, so arrange that before you rely on it.

**Is it certified?** No. Brigalow isn’t certified under any scheme, and hasn’t had an outside security test. Your assessor decides whether it suits you.

**Where does our data go?** Everything runs in your own Azure subscription, in an Australian region. If you turn on timestamps, a fingerprint goes to an outside service. Your files never do.

**Does signed mean safe?** It means the file passed the checks or a named person accepted it, and nobody has changed it since. That’s a lot better than today, but it isn’t a guarantee.

**Can someone get around it?** Signing doesn’t stop unsigned files. Windows does, once you turn on two settings. `AllSigned` refuses unsigned scripts, but someone can still get past it on purpose by piping a script’s text into PowerShell. App Control takes away most of what that script can do, and blocks unsigned programs. We tested both, and we recommend using both. Set `AllSigned` with Group Policy, because it’s easier to get past when it’s set on each computer.

**What happens if it goes down?** Files that are already signed keep working, because computers check signatures by themselves. You can’t sign new ones until it’s back.

**Can it sign Office macros?** Yes, if you turn it on. It takes current Word, Excel and PowerPoint files, and a person reads every macro before it’s signed. Signed macros ran in Excel, Word and PowerPoint 2024 with the strictest settings, and unsigned ones didn’t. Excel in Microsoft 365 Apps did the same. If you use another version, test it first.

**Can it sign programs and installers?** Yes, if you turn it on. It takes `.exe`, `.dll`, `.ocx` and `.msi` files up to 50 MB, and a person decides on every one. It won’t sign drivers, or files someone else has already signed.

**Does it run macros and programs to see what they do?** No. It runs only scripts. It scans the others for malware and points out risks. A reviewer can read every line of a macro, and every command an installer runs. For a program, they check where it came from and try it on a spare computer.

**Does it help with ASD Essentials or the Essential Eight?** Yes, with parts of both, mainly making sure only checked and authorised scripts run. It can help with macros, programs and installers too. It doesn’t make you compliant by itself. Section 10 of the *Security* document says what it covers and what you still have to do.

**How does it compare with other products?** Ask any product the same questions. Where are the keys? Can an administrator override a block? Can I check the audit log without trusting the vendor? Can I read the source code? For Brigalow, the answers are: in an HSM in Australia, no, yes, and yes.

**Can we run it ourselves, without Azure?** Yes, with your own server, PostgreSQL and an HSM. That takes more setting up, and needs testing with your HSM.

**Does it check files against threat intelligence?** Yes. It works with any TAXII 2.1 feed, for files, domains, addresses and links. It keeps checking after a file is signed, and stops downloads if something in it is listed later.

**Will it email our approvers?** Yes, from your own Microsoft 365 mailbox, with reminders. They still have to sign in to approve anything.

**What does it cost to run?** It uses eight Azure services. The *Azure Deployment Guide*, section 2, lists what each one charges for.

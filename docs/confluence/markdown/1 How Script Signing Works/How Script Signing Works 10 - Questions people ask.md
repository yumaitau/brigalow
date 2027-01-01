# How Script Signing Works 10 - Questions people ask

**Can an administrator get a bad file signed?** Not with one account. Administrators can’t override a block, and nobody can approve their own upload. Two people working together, or one person with two accounts, could get a risky file approved. The audit log would name both accounts. Anyone with full control of the Azure subscription could change Brigalow itself, so limit who has that.

**What if we sign something we shouldn’t have?** The signed copy keeps working, because computers check signatures without contacting Brigalow. Tell your security team straight away. They can remove it from the places it was shared, block it with App Control or, as a last resort, stop trusting the certificate. The last option affects everything signed with it.

**What if Brigalow is down?** Files that are already signed keep working. You can’t sign new ones until it’s back.

**Could someone steal the key?** It can’t be copied out of the HSM. Someone who took over Brigalow’s server could ask the HSM to sign things until they were stopped, which is why every signature is logged.

**Why not let everyone sign their own scripts on their own computer?** Then the key is on everyone’s computer, where it can be copied. Nobody has checked the scripts, and there’s no record of what was signed.

**Do our files leave Australia?** No. If you turn on timestamps or Azure Artifact Signing, those services receive fingerprints only.

**Does this cover Office macros?** Yes, if you turn it on. People upload Word, Excel and PowerPoint files the same way as scripts, and a person reads every macro before it’s signed.

Signed macros ran in Excel, Word and PowerPoint 2024 with Office’s strictest settings. Unsigned and altered ones didn’t. Excel in Microsoft 365 Apps gave the same results. We haven’t finished testing Word and PowerPoint there, or tested older versions, so test yours first. Office needs updates from about March 2021 or later.

**Does this cover programs and installers?** Yes, if you turn it on. It takes `.exe`, `.dll`, `.ocx` and `.msi` files up to 50 MB, and a person decides on every one. It doesn’t sign Windows drivers, or files someone else has already signed. Without App Control, Windows still runs unsigned programs.

**Can we use a certificate from a public authority instead?** Brigalow signs with the certificate you give its key. For files that you only use on your own computers, your own authority is simpler, and you control it.

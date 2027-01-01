# Administrator Guide 3 - Signing policies

A policy is a rule for one kind of signing: which key to use, who may ask, who has to approve, and whether a timestamp is needed. The script portal uses two.

| Policy | Used for | Approval |
|----|----|----|
| **Automatic** | Scripts that pass every check | None |
| **Review** | Scripts the checks send to a person, and every Office file, program and installer that isn’t blocked | One or more approvers |

![The Policies page](images/policies.png)

*Figure 1. The Policies page*

**If uploads need a policy that isn’t there,** this page says so at the top, and names it. Until it’s fixed, files that would use it end as **Couldn’t finish**. Either create it with exactly that name, including capitals, or have whoever runs Brigalow correct `--policies` and run the app command again.

![Only the capital letter is wrong here](images/policies-missing.png)

*Figure 2. Only the capital letter is wrong here*

## 3.1 Choose what gets signed without a person

Brigalow can sign the simplest scripts by itself. You choose how far that goes:

| Setting | Signed without a person | Choose it if |
|----|----|----|
| **`nothing`** | Nothing. Someone reads every script | You want two people behind every signature. The setup steps start a new site this way |
| **`plain`** | Scripts that only read, calculate or print | You want harmless scripts signed in minutes |
| **`reports`** | Those, and everyday Windows reports, such as *list the stopped services* | Your reviewers mostly see harmless reports, and have started waving them through |

Office files, programs and installers always need a person. Dangerous files are always blocked.

> **Note:** **We recommend starting with `nothing`,** so a person reads every script. The setup steps in the *Azure Deployment Guide* do that for you. If nobody ever set it, a site uses `plain`. Move to `plain` once someone outside your team has tested Brigalow’s security, or your security team has accepted the risk in writing. The cost is that harmless scripts wait for a reviewer too.

**With `plain` or `reports`, some signed scripts have been checked but never read.** The check sends anything it can’t follow to a person, and we test it with every trick we know. Someone determined on the inside could still find a new one. If you can’t accept that, choose `nothing`.

**With `reports`, the usual sandbox can’t try the extra commands,** because it runs Linux. Only the code review rules check them. There are 40, such as `Get-Service` and `Get-ADUser`, and they can’t reach another computer or domain, use another account or show a password. A signed report can read more about your computers and people than before, but it can only print it.

**There’s also a Windows sandbox, which is off to begin with.** It tries scripts on Windows when the Linux one can’t, or when a person has to read them. If you use `plain`, a script that only reads Windows details can then be signed once it’s been tried there, with no person reading it. Active Directory commands still need a person, because the sandbox isn’t in a domain. Reviewers also see every command a script ran, with what it was really given:

![What a script ran on Windows, for its reviewer](images/review-windows.png)

*Figure 3. What a script ran on Windows, for its reviewer*

SOP 23 turns it on. `docs/decisions/0016-windows-sandbox.md` says what it can’t see.

Your Azure operator changes this with SOP 22. **Agree it with your security team first,** and write down who decided. `docs/decisions/0010-without-review.md` has the details.

![A harmless script, waiting because this organisation reads everything](images/review-by-choice.png)

*Figure 4. A harmless script, waiting because this organisation reads everything*

## 3.2 Create a policy

1.  Open **Policies** and choose **Create a policy**.
2.  Give it a name. Adding the month helps, such as `scripts-review-2027-02`.
3.  Choose the key. A key made for uploaded files gives you a policy for uploaded files.
4.  Choose the rest, using the table below.
5.  Check everything, because you can’t change it later. Then choose **Create policy**.
6.  The page says whether uploads use it already, as on a new site. If they don’t yet, ask whoever runs the server to switch to the new policy. SOP 7 in the *Standard Operating Procedures* has the steps. Nothing changes until they do.

| Setting | Our advice |
|----|----|
| **Timestamp** | Required, once you’ve set up a timestamp service. Without one, signatures stop working when the certificate ends |
| **Hash in signatures** | SHA-256, unless your security team asks for another. See below |
| **Who approves requests** | Anyone with the Approver role, so you manage reviewers on the **Users** page. If you name people instead, they need the Approver role too |
| **How many must approve** | 1 to start. Use 2 if what you sign reaches important systems. The same number applies to scripts, Office files and programs |
| **Hours they have to decide** | 168, which is a week and the longest allowed |
| **Only these pipelines** | Leave it empty for uploaded files. Section 12 covers pipelines |

One rejection always stops a request, however many people must approve.

## 3.3 Choose another hash

A signature covers a fingerprint of the file, and the hash is how that fingerprint is worked out. **SHA-256 is approved today and works everywhere we’ve tried, so keep it unless your security team asks for another.** The ISM prefers SHA-384 or SHA-512, and its guidelines say that SHA-256 won’t be approved beyond 2030.

- **What gets it:** scripts, formatting files, programs and installers. Office macros always get SHA-256, even under a policy with another hash, and the **Policies** page says so.
- **What it needs:** an RSA key in your own vault or HSM. An ECDSA key and Azure Artifact Signing only sign with SHA-256.
- **What we tried:** Windows, its `signtool` and both versions of PowerShell accept files with each of the three. **We haven’t tried App Control or older versions of Windows,** so sign one of each kind of file and try it on your own computers first.
- **How to switch:** make a new automatic and a new review policy with the same hash, then have whoever runs the server switch to them (SOP 7). Files that are signed already keep the signature they have, and it stays good.
- **You can’t easily go back to a version before 1.115 after that.** SOP 14 says what it takes.

## 3.4 Policies can’t be edited

This is deliberate. Each signature records the policy that allowed it, so changing a policy would change history. To change a rule, create a new policy with a new name and switch to it.

## 3.5 What the page says after you make a policy

- **A policy for uploaded files:** whether uploads use it already. If they don’t, ask whoever runs the server to put its name in the settings. If the settings want approvers for that name and the policy has none, uploads can’t use it, so make another one with a new name. If its key is offline, files are only signed while a release window is open. Outside one they fail, and have to be uploaded again.
- **Any other policy:** pipelines can use it straight away. If its key is offline, they can only use it while a release window is open.

**In lab mode** with a real HSM, a policy for uploaded files can’t use the HSM’s keys. The form leaves them out and says why. Lab mode is only for tests, so whoever runs the server has to change the mode to production.

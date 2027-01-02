# Administrator Guide 11 - Programs and installers

Brigalow can sign Windows programs (`.exe`), libraries (`.dll` and `.ocx`) and installers (`.msi`). It’s off until you turn it on.

> **Warning:** **Signing programs is only half the job.** Without App Control, unsigned and altered programs still run. Guide 9 covers setting that up.

## 11.1 How it differs from scripts

|  | PowerShell scripts | Programs and installers |
|----|----|----|
| **Who decides** | Harmless ones are signed automatically | A person, unless the checks block it |
| **What a reviewer goes on** | The whole script | Where it came from, what Brigalow can read in it, and trying it out |
| **Sandbox** | Runs the script | Scans the file for malware. It can’t run Windows programs |
| **What’s signed** | The whole script | The whole file. Signing an installer doesn’t sign the files inside it |
| **What makes computers insist on it** | `AllSigned` and App Control | App Control |
| **Largest file** | 20 MB | 50 MB |

Programs are checked one at a time, with nothing else running. A script waits for the one being checked now and at most one more, however many programs are in the queue.

## 11.2 What changes for reviewers

Nobody can read a finished program the way they can read a script. So whoever uploads one has to fill in **Where did it come from?**, and Brigalow won’t take the file without it. The answer is kept with the file and in the audit log.

![What the uploader says about an installer, and what the file says about itself](images/program-about.png)

*Figure 1. What the uploader says about an installer, and what the file says about itself*

None of that is proof. A reviewer needs to:

1.  **Check where it came from,** by opening the build or asking the maker.
2.  **Read what Brigalow found.** For an installer, that’s every command and script it runs, and the services, settings and files it installs. For a program, it’s the maker, product, version, libraries and warning signs.
3.  **Try it out.** They choose **download it to test**. The copy’s name ends in `.unsigned`, so it can’t start by accident.

![What an installer would do to a computer](images/program-findings.png)

*Figure 2. What an installer would do to a computer*

Choose reviewers who can check with the maker, and give them a spare computer that isn’t connected to anything important. The steps are in the *User Guide*, guide 10. Once programs are turned on, they’re also in Brigalow under **Help**.

## 11.3 Turn it on

Your Azure operator updates the sandbox image, adds `--programs` to the deployment command and restarts Brigalow. SOP 20 has the steps, including a test and a way back.

**Keep `--programs` in the command from then on.** A later run without it stops and changes nothing. To turn it off, take it out and add `--turn-off programs` once. That stops new uploads, but people can still download files that are already signed.

## 11.4 Choose who can upload them

> **Note:** **When you turn programs on, anyone who can already upload every type of file can upload programs too.** People you’ve limited to certain types can’t, until you tick the new box.

1.  Open **Users** and choose the person’s name.
2.  Under **What they can upload**, tick or untick **Programs and installers**.
3.  Choose **Save access**. They’re signed out, and the change applies when they sign in again.

Keep this list short. Most people who write scripts don’t need it.

## 11.5 What Brigalow won’t sign

| File | What to do instead |
|----|----|
| One its maker has already signed | Trust that maker in your App Control policy. Signing it again would hide who made it |
| A Windows driver | Nothing. Drivers need Microsoft’s own signature |
| `.zip` or `.cab` | Take the programs and installers out, and upload those |
| `.msix`, `.appx`, `.msp`, and other patches or transforms | They aren’t supported yet |
| Anything over 50 MB | A build system can send the file’s fingerprint and sign through the PKCS#11 module. **None of Brigalow’s checks see the file then.** See `docs/integrations/pkcs11.md` in the repository |

## 11.6 What it doesn’t do

- **It doesn’t show that a program is safe.** A signature means a named person accepted this exact file.
- **It doesn’t check the files inside an installer.** The malware scan unpacks them, but a reviewer sees only their names and sizes. Get a program signed first, build the installer with the signed copy, then get the installer signed.
- **It doesn’t make other organisations’ computers trust it.** Windows there will still say the publisher is unknown.

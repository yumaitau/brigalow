# How Script Signing Works 3 - How Brigalow makes one

## 3.1 First, the script has to earn it

Brigalow doesn’t sign whatever it’s given. Every script goes through the same checks.

![A script’s journey, and who does what](images/journey.png)

*Figure 1. A script’s journey, and who does what*

1.  **Someone uploads the script.** Brigalow stores it exactly as it was sent.
2.  **The checks run.** A malware scanner reads it, a set of rules reads the code, then it runs in a sealed, throwaway computer with no network. That usually takes a few minutes.
3.  **The result decides what happens next.**

| Result | What Brigalow does | Example |
|----|----|----|
| Harmless | Waits for a reviewer at a new site. You can choose to have these signed straight away | A script that lists large files |
| Risky | Waits for a reviewer, who can’t be whoever sent it | A script that restarts a service |
| Dangerous | Blocks it. Nobody can override that | A script that downloads code and runs it |

Restarting a service isn’t wrong. It just means a person should look first.

**Office macros, programs and installers always wait for a reviewer.** Brigalow scans the file and points out risks, but it can’t run these to see what they do. Dangerous ones are still blocked.

Reviewers can read all of a macro’s code, but nobody can read a finished program that way. So the uploader has to say where a program came from, and the reviewer checks that. For an installer, the reviewer can also read every command it runs, and what it installs and changes.

## 3.2 Then, it’s signed

![How a signature is made](images/sign-make.png)

*Figure 2. How a signature is made*

1.  Brigalow works out the file’s fingerprint.
2.  It sends **only the fingerprint** to the HSM. The file itself never goes there.
3.  The HSM signs the fingerprint with the private key and sends back the signature.
4.  If timestamps are turned on, a separate service confirms the time.
5.  Brigalow adds the signature to a copy of the file, then checks the result before anyone can download it.

The person’s original isn’t touched. They download a signed copy and use that.

**Office files have one more step.** Office can keep a macro twice: as the code people read, and as a compiled copy that computers run. If the two differed, a reviewer could approve one thing and the computer could run another. Brigalow removes the compiled copy and signs the code the reviewer saw.

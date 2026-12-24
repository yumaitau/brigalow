# Test Evidence 4 - What Windows did with scripts

Kim used the files from the shared folder, like anyone in a department would.

| Kim tried to | `AllSigned` by Group Policy | `AllSigned` and App Control |
|----|----|----|
| Run the signed script | Ran | Ran |
| Run the unsigned one | Refused | Refused |
| Run a signed one with one character changed | Refused | Refused |
| Run the unsigned one with `-ExecutionPolicy Bypass` | Refused | Refused |
| Pipe the unsigned text into PowerShell | **Ran, with full freedom** | Ran, but restricted |

![Windows runs the signed script and refuses the unsigned one, even with Bypass](images/windows-lab-scripts-user.png)

*Figure 1. Windows runs the signed script and refuses the unsigned one, even with Bypass*

**A signature doesn’t give anyone more rights.** When Kim ran the signed script that restarts the print service, Windows wouldn’t let it, because Kim isn’t an administrator. When Priya ran it, the service restarted.

![Priya runs the signed script, and the print service restarts](images/windows-lab-scripts-administrator.png)

*Figure 2. Priya runs the signed script, and the print service restarts*

> **Note:** In an earlier test, `AllSigned` was set on the computer itself and not by Group Policy. There, `-ExecutionPolicy Bypass` did get past it. Use Group Policy.

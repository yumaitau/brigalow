# How Script Signing Works 7 - Making Windows insist on it

Signing on its own doesn’t stop anything. Windows has two settings that do, and they’re strongest together.

|  | `AllSigned` | App Control for Business |
|----|----|----|
| **What it is** | A PowerShell setting | A Windows security feature |
| **What it stops** | Running an unsigned script by mistake. It does nothing about programs | Unapproved programs and installers, and unapproved scripts doing powerful things |
| **Can someone get around it?** | Yes, on purpose | Much harder. That’s what it’s for |
| **How hard is it to set up?** | Easy | Needs planning and a trial period |

We tested both on Windows Server 2025, with `AllSigned` set by Group Policy:

|  | `AllSigned` only | `AllSigned` and App Control |
|----|----|----|
| Signed script | Runs normally | Runs normally |
| Unsigned or altered script | Refused | Refused |
| Unsigned script, with `-ExecutionPolicy Bypass` on the command line | Refused | Refused |
| Unsigned script, with its text piped into PowerShell | **Runs normally** | Runs, but with its powers taken away |
| Unsigned or altered program | **Runs** | Blocked |

**Set `AllSigned` with Group Policy, not on each computer.** When it’s set on the computer itself, `-ExecutionPolicy Bypass` is enough to get past it. Group Policy closes that gap. Piping the text in works either way, and that’s why you need App Control too.

**PowerShell 7 has its own setting.** It ignores the one for Windows PowerShell, so it needs setting as well. With that done, PowerShell 7.6 gave the same results. PowerShell 7.7.1 refused signed scripts too for ordinary users, which looks like a fault, so use 7.6.

We got the same results on Windows 11. We haven’t tested App Control sent out by Group Policy or Intune.

Microsoft calls `AllSigned` a way to prevent mistakes, not a security boundary. Use it for good habits, and App Control for protection. The *Administrator Guide* covers rolling them out.

Neither one controls Office macros. Office has its own setting, which runs only macros signed by a publisher you trust. Guide 10 in the *Administrator Guide* covers it.

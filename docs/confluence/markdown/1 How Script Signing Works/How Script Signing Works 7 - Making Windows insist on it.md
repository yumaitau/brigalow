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

We haven’t tested Windows 11, PowerShell 7, or App Control sent out by Group Policy or Intune.

Microsoft calls `AllSigned` a way to prevent mistakes, not a security boundary. Use it for good habits, and App Control for protection. The *Administrator Guide* covers rolling them out.

Neither one controls Office macros. Office has its own setting, which runs only macros signed by a publisher you trust. Guide 10 in the *Administrator Guide* covers it.

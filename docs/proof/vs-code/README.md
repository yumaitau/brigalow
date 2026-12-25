# Signing from Visual Studio Code: evidence

Tested on 26 December 2026 with Visual Studio Code on Windows Server 2025, and with our test site in Azure Australia East. The design is in [decision 0013](../../decisions/0013-editor.md).

## In the editor

We set Visual Studio Code up the way Brigalow's Help page says, using the task from that page without changing it. Then we opened three scripts and pressed **Ctrl+Shift+B** in each.

| Script | What happened |
|---|---|
| Restarts the print spooler | A yellow line under `Restart-Service`, because a reviewer has to read it |
| Downloads something and runs it | A red line where that happens. It wasn't signed |
| Lists the drives and how full they are | Signed. The copy was saved in `Signed`, and Windows said it was `Valid` |

![A warning on the line that restarts a service, and in the list of problems](needs-review.png)

![Errors and warnings on the lines that download and run code](blocked.png)

![A signed copy, saved next to the original](signed.png)

The computer was a clean one from GitHub, which can't reach our test site. So a stand-in answered at the address in the pictures. It gave back exactly what our real site had said about the same three scripts that morning, and signed with a certificate made for the test.

## With the real site

We sent the same three scripts to our test site with the same command, from PowerShell 7 on a Mac. One was signed, one is waiting for a reviewer, and one was blocked, each with its line numbers. Sign-in used the Azure CLI, with no password or token.

## What we fixed along the way

- Sending several scripts at once lost track of one, so it would have been sent again. Each now has a record of its own.
- `az login` stops for people with no Azure subscription, which is most developers. The guides now add `--allow-no-subscriptions`.
- A signed copy could have replaced a file that happened to have the same name. It's now refused.

## Not tested

- The whole thing on one Windows computer with the real site.
- Visual Studio Code on a Mac or Linux. The task runs Windows PowerShell.

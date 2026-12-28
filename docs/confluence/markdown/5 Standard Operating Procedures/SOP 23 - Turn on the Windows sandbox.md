# SOP 23 - Turn on the Windows sandbox

| Procedure |  |
|----|----|
| Purpose | Try scripts on Windows as well, so fewer need a reviewer and reviewers see more |
| Who | Azure operator, with the security team’s agreement |
| When | Your reviewers mostly see scripts that only read Windows details, or want to see what a script does on Windows |
| Time | 30 minutes, with a short restart |

**Before you start**

- Read `docs/decisions/0016-windows-sandbox.md`. **If you use `plain`, this lets Brigalow sign some scripts that a person reads now.** Get the security team’s choice in writing. With `nothing`, a person still reads every script, and just sees more.
- Upgrade first if your site is from before 28 December 2026 (SOP 14).

**Steps**

1.  Open a working session (*Azure Deployment Guide*, section 12). Step 3 restarts Brigalow. Files being checked start again by themselves.

2.  Build the image. It takes about five minutes, and goes in the same place as the other sandbox with its own label:

    ``` bash
    az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:windows --platform windows deploy/sandbox-windows
    ```

3.  In `$W/app-command`, add `--windows-sandbox` to the end and leave everything else as it is. Then run it:

    ``` bash
    source "$W/app-command"
    ```

**Check it worked.** Upload a script with one line, `Get-Service -Name EventLog`. It says **Checking** for longer than usual. That’s often six minutes, and can be 15. Then its page has **What it ran on Windows**, with that command in it. With `plain`, it’s **Signed**.

**If a script doesn’t show what it ran on Windows,** Azure may have had no room for a Windows container, or six scripts were already ahead of it. A person decides, as before. Look for `couldn't be tried on Windows` in Log Analytics.

**If it goes wrong.** In `$W/app-command`, replace `--windows-sandbox` with `--turn-off windows-sandbox` and run it. Then take `--turn-off windows-sandbox` out too, so it isn’t there next time. Scripts that are already signed stay signed. The next daily check goes by what was tried before each one was signed.

**Record.** Who agreed to it, and when.

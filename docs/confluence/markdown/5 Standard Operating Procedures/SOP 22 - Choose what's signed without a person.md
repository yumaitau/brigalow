# SOP 22 - Choose what's signed without a person

| Procedure |  |
|----|----|
| Purpose | Have a person read every script, or let more harmless ones through |
| Who | Azure operator, with the security team’s agreement |
| When | Before you go live, and whenever your security team changes its mind |
| Time | 20 minutes, with a short restart |

**Before you start**

- Read the three settings in the *Administrator Guide*, section 3. Get the security team’s choice in writing.
- For `nothing`, make sure you have enough approvers. Every script will wait for one.
- For `reports`, rebuild the sandbox image first (SOP 12) if yours is from before 26 December 2026.

**Steps**

1.  Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves.

2.  In `$W/app-command`, add `--without-review nothing` to the end, or `plain` or `reports`. If it’s there already, change it. Leave everything else as it is. Then run it:

    ``` bash
    source "$W/app-command"
    ```

3.  Read the last line it prints. It says what’s now signed with no person reading it.

**Check it worked.** Upload a script with one line, `Get-Date`:

| Setting | You should see |
|----|----|
| `nothing` | **Needs review**, and “Your organisation has a person read every script” |
| `plain` or `reports` | **Signed** |

For `reports`, also upload one with the line `Get-Service`. It should be signed, with a note that the sandbox couldn’t try that command.

**It only affects new uploads.** Scripts that are already signed stay signed. If nobody read one, its page says **Not needed** under **Reviewed**.

**If it goes wrong.** Change the setting back in `$W/app-command` and run it again. Leaving it out doesn’t change anything, because Brigalow keeps the last choice.

**Record.** The setting, who agreed to it, and when.

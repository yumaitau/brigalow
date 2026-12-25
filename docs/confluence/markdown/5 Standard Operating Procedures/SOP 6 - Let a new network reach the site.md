# SOP 6 - Let a new network reach the site

| Procedure |                                            |
|-----------|--------------------------------------------|
| Purpose   | Allow a new office or VPN to open Brigalow |
| Who       | Azure operator                             |
| When      | A network change is approved               |
| Time      | 15 minutes, and a short interruption       |

**Before you start.** Get the exact public range from your network team, such as `203.0.113.0/28`. Don’t use a range that belongs to a mobile or home internet provider, because other people share it.

1.  Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

2.  Open `$W/app-command`. Add another `--allow <range>` and leave everything else as it is.

3.  Run it:

    ``` bash
    source "$W/app-command"
    ```

4.  Store the changed folder where your team keeps it, and delete the copy on your computer.

**Check it worked.** Someone on the new network can sign in, someone on an old one still can, and a phone on mobile data can’t.

**Record.** The change number and the range.

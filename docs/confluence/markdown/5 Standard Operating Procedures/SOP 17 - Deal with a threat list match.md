# SOP 17 - Deal with a threat list match

| Procedure |  |
|----|----|
| Purpose | Act on a file that’s on a threat list, or that mentions something attackers use |
| Who | Security team, with an administrator |
| When | Straight away for a signed file. The same day for a blocked one |
| Time | Depends on what you find |

**If the file is already signed**

Brigalow has stopped anyone downloading it, but copies on computers still run.

1.  Open **Threat lists** and choose the file. Its page says which list, what it matched and when.

    ![A signed script that’s now on a threat list](images/listed.png)

    *Figure 1. A signed script that’s now on a threat list*

2.  Treat it as real until you know otherwise. Follow SOP 4 to find and stop the copies.

3.  Talk to whoever uploaded it. Did they write that part? Where did it come from? For a program or installer, the page shows what they said when they uploaded it.

4.  Look at the other files they uploaded. In **Audit log**, search for their name.

**If the file was blocked**

1.  Open its page and read **What the checks found**. It names the list and what matched.

    ![What matched, and on which list](images/indicators-found.png)

    *Figure 2. What matched, and on which list*

2.  Ask whoever uploaded it why the address is there. If they don’t know, treat their computer as suspect.

3.  If it’s a program someone else made, make sure nobody runs it, and ask the maker about it.

**If the list is wrong**

Do this only when your security team agrees that the address is safe.

1.  Open a working session (*Azure Deployment Guide*, section 12). Check that nothing is **Checking**.
2.  In `$W/threat-feeds.json`, add the domain or address to that feed’s `ignore` list, such as `"ignore": ["github.com"]`. This covers every name under it too.
3.  Run `source "$W/app-command"`, then store the private folder again.
4.  Tell the feed’s owner, so they can correct it.

**Check it worked.** The signed file can be downloaded again, or the blocked one isn’t blocked when it’s uploaded again.

**Record.** The file, the list and what it matched, what you decided and who agreed. Review the `ignore` list every three months with SOP 5.

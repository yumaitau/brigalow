# SOP 17 - Deal with a threat list match or a blocked file

| Procedure |  |
|----|----|
| Purpose | Act on a file that’s on a threat list, that mentions something attackers use, or that was blocked after it was signed |
| Who | Security team, with an administrator |
| When | Straight away for a signed file. The same day for a blocked one |
| Time | Depends on what you find |

**If the file is already signed**

Brigalow has stopped anyone downloading it, but copies on computers still run.

1.  Open **Scripts**, choose **Signed files**, then **Now blocked**. Choose the file. Its page says what was found and when. If a reviewer stopped it, it says who and why.

    ![A signed script that’s now on a threat list](images/listed.png)

    *Figure 1. A signed script that’s now on a threat list*

2.  Treat it as real until you know otherwise. Follow SOP 4 from step 2 to find and stop the copies.

3.  Talk to whoever uploaded it. Did they write that part? Where did it come from? For a program or installer, the page shows what they said when they uploaded it.

4.  Look at the other files they uploaded. In **Scripts**, search for their name. To see everything else they did, search for it in **Audit log** too.

**If the file was blocked before it was signed**

1.  Open its page and read **What the checks found**. It names the list and what matched.

    ![What matched, and on which list](images/indicators-found.png)

    *Figure 2. What matched, and on which list*

2.  Ask whoever uploaded it why the address is there. If they don’t know, treat their computer as suspect.

3.  If it’s a program someone else made, make sure nobody runs it, and ask the maker about it.

**If the list has taken the entry out again**

Administrators get an email about it. New files with that address are signed as usual. The signed ones it blocked stay blocked until you decide.

1.  Ask whoever runs the list, or your security team, why it went. **It can be because it was wrong, or because an attacker has stopped using the address.** In the second case, leave the files blocked, and stop them yourself with SOP 4.

2.  If it was wrong, open **Threat lists** as an administrator. Find the box with that entry, and choose **Let people use them again**.

3.  Say how you know, then confirm. One word isn’t enough. The audit log keeps it as `threat.cleared`, with one entry for each file.

    ![An entry that a list has taken out](images/taken-out.png)

    *Figure 3. An entry that a list has taken out*

This covers every file that only this entry blocked. One that somebody stopped, or that’s on a list for something else, stays blocked. Everyone who had an email that asked them to wait gets another, which says that they can use the file. If the list names the address again, the files are blocked again.

**If the list is wrong and still has the entry**

Do this only when your security team agrees that the address is safe. **It lasts until somebody takes it out of `ignore`,** so Brigalow won’t notice if an attacker uses that address later.

1.  Open a working session (*Azure Deployment Guide*, section 12). Check that nothing is **Checking**.
2.  In `$W/threat-feeds.json`, add the domain or address to that feed’s `ignore` list, such as `"ignore": ["github.com"]`. This covers every name under it too. A signed file that matches something else on a list stays blocked, and administrators get an email about that.
3.  Run `source "$W/app-command"`, then store the private folder again.
4.  Tell the feed’s owner, so they can correct it.
5.  Once the list has corrected it, take the address out of `ignore` again and run the command once more. Then follow the steps above, or the files are blocked again.

**If the malware match is wrong**

Scanners sometimes match harmless files. Do this only when your security team agrees.

1.  Report it to ClamAV, at `https://www.clamav.net/reports/fp`. Don’t send a file that has anything private in it.
2.  Once they’ve corrected it, rebuild the sandbox image with SOP 12. Brigalow checks the file again within a day, and clears it if nothing is found.

**Check it worked.** The signed file can be downloaded again, or the blocked one isn’t blocked when it’s uploaded again.

**Record.** The file, the list and what it matched, what you decided and who agreed. Review the `ignore` list every three months with SOP 5.

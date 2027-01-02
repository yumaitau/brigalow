# SOP 10 - Do the daily check

| Procedure |                                      |
|-----------|--------------------------------------|
| Purpose   | Notice problems before your staff do |
| Who       | Administrator                        |
| When      | Every working day                    |
| Time      | 5 minutes                            |

1.  Open **Overview**. Anything that needs attention is at the top, above **Recent uploads**, with a button or links that take you to it:

    - people waiting for access
    - requests that close in the next day with no decision
    - files that have been checking for over 15 minutes, or couldn’t be finished
    - signed files that are now blocked, or need a reviewer
    - certificates that end soon
    - API tokens that stop working within 5 days
    - a list of known malware that’s more than a week old
    - the Windows sandbox not working, if you use it
    - your SIEM, email or threat lists not working
    - the website’s clock and the database’s disagreeing

    ![The Overview page with several things to look at](images/overview-alerts.png)

    *Figure 1. The Overview page with several things to look at*

2.  Deal with each one, using the table below. If only **Recent uploads** is there, nothing needs you.

3.  Open **Audit log** and choose **Sign-ins and access**. Look for access changes you didn’t expect. Changes to groups are in Entra ID’s audit log, not here.

| If you see | Do this |
|----|----|
| **A clock is wrong** | Tell the person who runs the server today. On Azure, both clocks are Microsoft’s, so raise it with them. On your own servers, check the time service on each. It shows from one minute apart. **If this server is more than 30 seconds slow, builds that need no token are refused,** and the audit log says their identity isn’t valid yet. Sign-ins may fail too. From five minutes, no request is closed for its certificate until the clock is right. Then everything carries on by itself. Run the builds that were refused again |
| Requests that close soon | Remind the reviewers. **Approvals** says who can decide |
| Files still checking after 15 minutes | Programs and installers are checked one at a time, so scripts can wait for one or two of them. Scripts being tried on Windows aren’t listed until 45 minutes have gone. If nothing moves, see the *Administrator Guide*, “When something goes wrong” |
| **Files waiting for a service that doesn’t answer** | Open one to see which. Brigalow keeps trying for 24 hours, and signs them by itself. If it lasts more than an hour, tell the person who runs the server. After 24 hours, files have to be uploaded and approved again |
| Files that couldn’t be finished | Ask for them to be uploaded again. If it keeps happening, see the *Administrator Guide*, “When something goes wrong” |
| A file that “no longer matched what was uploaded and approved” | SOP 24, straight away |
| Certificates that end soon | SOP 8 |
| A key is **Off where it’s kept** | Ask whoever looks after the vault whether turning it off was a mistake. If it was, have them turn it back on; Brigalow signs waiting files within about ten minutes. If it was on purpose, disable the key in Brigalow too, and replace it with SOP 8. **If no other project has a key, have it turned on again first, and leave it on until step 12 of SOP 8 has disconnected it.** Brigalow can’t start again while it’s off |
| API tokens that stop working soon | *Administrator Guide*, “Create an API token”. Make a new one, put it where the old one was, then turn the old one off |
| An old list of known malware | SOP 12 |
| **Scripts aren’t being tried on Windows** | “If it stops working”, at the end of SOP 23. Nothing is signed that shouldn’t be, but reviewers get more to read |
| **Not getting through** on the SIEM page | SOP 11 |
| A warning on **Email** or **Threat lists** | SOP 16 |
| **Signed files now on a threat list**, or **now blocked** on the Overview | SOP 17, straight away |
| Signed files that **need a reviewer** on the Overview | Ask a reviewer who didn’t upload them to read them |
| An access change nobody can explain | Block the person who made it (SOP 3) and tell your security team |
| A blocked file that matched malware | Tell your security team, and check the computer it was uploaded from |

**Record.** Only if you found something.

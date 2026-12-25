# SOP 10 - Do the daily check

| Procedure |                                      |
|-----------|--------------------------------------|
| Purpose   | Notice problems before your staff do |
| Who       | Administrator                        |
| When      | Every working day                    |
| Time      | 5 minutes                            |

1.  Open **Scripts** and choose **In progress**. Look for any that have been **Checking** for more than 15 minutes. Programs and installers are checked one at a time, so a few big ones can hold up the rest. Then choose **Not signed** and look for several that **Couldn’t finish**.

2.  Open **Approvals**. Open anything that’s been waiting a while and check **Decide by**. If it closes in the next day, remind its reviewers.

    ![Files waiting for a reviewer](images/approvals.png)

    *Figure 1. Files waiting for a reviewer*

3.  Open **Sentinel** (or **Splunk**, or **SIEM**). It should say **Up to date** or **Sent**.

    ![A connection that’s up to date](images/siem.png)

    *Figure 2. A connection that’s up to date*

4.  Open **Threat lists** and **Email**, if you use them. Both should have no warnings.

5.  Open **Users**. If anyone is under **Waiting for access**, check whether they should be.

6.  Open **Audit log** and choose **Sign-ins and access**. Look for access changes you didn’t expect. Changes to groups are in Entra ID’s audit log, not here.

| If you see | Do this |
|----|----|
| Many files couldn’t finish | *Administrator Guide*, “When something goes wrong” |
| **Not getting through** on the SIEM page | SOP 11 |
| A warning on **Email** or **Threat lists** | SOP 16 |
| **Signed files now on a threat list**, or **now blocked** on the Overview | SOP 17, straight away |
| Signed files that **need a reviewer** on the Overview | Ask a reviewer who didn’t upload them to read them |
| An access change nobody can explain | Block the person who made it (SOP 3) and tell your security team |
| A blocked file that matched malware | Tell your security team, and check the computer it was uploaded from |

**Record.** Only if you found something.

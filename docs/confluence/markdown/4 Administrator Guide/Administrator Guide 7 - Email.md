# Administrator Guide 7 - Email

Brigalow can email people from a Microsoft 365 mailbox when something needs them. It signs in as its own managed identity, so there’s no password to look after.

![How a reviewer hears about a script](images/mail-flow.png)

*Figure 1. How a reviewer hears about a script*

![The Email page](images/email.png)

*Figure 2. The Email page*

## 7.1 What it sends

| Who | When |
|----|----|
| Reviewers | A file needs their decision. Again after 24 hours, and 24 hours before it closes. Also if an approval stops counting, with who gave it |
| Whoever uploaded it | A reviewer approves or rejects it, or nobody decides in time |
| Administrators | Someone is waiting for access |
| Every administrator, including the one who did it | Someone is made an approver or administrator on the **Users** page. It says who by. Roles from groups are in Entra ID’s log, not here |
| Every administrator, including whoever did it and the one it happened to | An administrator is blocked, or their role is taken away on the **Users** page. They hear even though they can’t sign in any more. It’s there because someone who has taken over an account may lock the others out first |
| Administrators | Nobody can approve a file. It says how many files wait in the same folder, and what you can do: give somebody the Approver role, or change a policy that names people who’ve left |
| Administrators | A signed file turns up on a threat list |
| Administrators | Someone chooses when old files will be deleted |
| Administrators | The audit log hasn’t reached your SIEM for an hour, or a threat list hasn’t updated for a day |
| Administrators, the file’s owner, whoever uploaded it, and everybody who downloaded it | Somebody stops a signed file, or the daily check finds something harmful in it. Builds aren’t people, so look at **See who downloaded it** for those. |
| The file’s owner, and whoever uploaded or downloaded it | A signed file turns up on a threat list. They’re asked not to run it for now, nor to delete it, because a list can be wrong. They get another email when the file can be used again |
| Administrators | A threat list takes out an entry that still blocks signed files. Somebody has to decide (SOP 17) |
| Administrators, reviewers who can read it, and the file’s owner | A signed file that nobody read needs a reviewer. One message a day, however many there are |
| The file’s owner | A signed file is due in two weeks, and again when it’s due. One message for all the files that are due on the same day. Only if you have owners asked |
| Administrators | The same, for files that nobody can answer for: a build sent them, or their owner has left or can’t open them any more |
| The new owner | An administrator hands files over. One message, however many there are |
| Administrators | Someone ends a hold on a file |
| Administrators | An API token stops working in 5 days, and again a day before. Ones made to last less than a week are left out |
| Administrators, including whoever did it | Somebody makes a signing policy or an API token. It says who, for which project, and for a policy, how many people have to approve. If nobody knows about it, block their account and tell your security team |
| Administrators and key custodians, including whoever did it | A key is activated, so it can sign. It says who did it, and which certificate it has. If nobody knows about it, turn the key off (SOP 9) |
| Administrators and key custodians | A signing certificate expires in 60, 30, 14, 7 or 1 days, or has expired. Certificates that renew themselves are left out |
| Administrators and key custodians | An active signing key is turned off or deleted where it’s kept, such as in Azure Key Vault. It names the key and its project, and says what to do. Sent once while it stays off, including across a restart, and again if it’s turned back on and off later. People who only have roles in projects never get it |

Several things for one person go in one email. It lists up to 30 of each kind, and says how many more there are. If something is dealt with before the email goes, it’s left out.

## 7.2 What nobody hears about

**Without email, nobody is told any of this.** That includes an administrator who locks out the others. Until it’s set up:

1.  Open the **Overview** each day. It shows whether anything stops files from being signed, certificates that are ending, and files, policies and keys that need someone.
2.  In the **Audit log**, choose **Sign-ins and access** each week. It shows every change to someone’s access, and who made it.

If Brigalow sends its log to your SIEM, an alert there does the second one for you (guide 6).

**With or without email, Brigalow can’t see a change to an Entra ID group.** Someone who’s added to the administrators’ group gets that role when they next sign in, and Brigalow neither sends an email nor adds an entry to its log. Set up an alert in Entra ID for changes to those groups. The **Email** page says both of these too.

![The Email page before it’s set up](images/email-none.png)

*Figure 3. The Email page before it’s set up*

![An email to a reviewer](images/message.png)

*Figure 4. An email to a reviewer*

## 7.3 Check it’s working

1.  Choose **Email** in the menu.
2.  Choose **Send me a test email**. It should arrive within two minutes.
3.  Look for **Brigalow can’t email everyone**. It lists people whose sign-in name isn’t an email address, or belongs to somebody else now.

If the page says **Not getting through**, follow SOP 16.

![The Email page when something’s wrong](images/email-failing.png)

*Figure 5. The Email page when something’s wrong*

## 7.4 Why nobody can approve from an email

A reviewer has to look at the file, and an email doesn’t show it. Mail systems also open links on their own to check them, so a link that approved something could be “clicked” by a machine.

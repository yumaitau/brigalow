# SOP 16 - Get email or a threat list working again

| Procedure |  |
|----|----|
| Purpose | Restore Brigalow’s emails or a threat list |
| Who | Administrator, with the Azure operator or Exchange administrator |
| When | The **Email** page says **Not getting through**, or **Threat lists** says **Can’t update** |
| Time | 15 to 60 minutes |

Brigalow keeps trying while either is down. When email is back, it sends the ones that still matter, but it gives up on each one after about a week. Files are compared with the last copy of the list, and each file’s page says so.

1.  Open the page and read **What’s wrong** and since when.

    ![The Email page when something’s wrong](images/email-failing.png)

    *Figure 1. The Email page when something’s wrong*

2.  Fix the cause:

    | It says | What to do |
    |----|----|
    | Brigalow isn’t allowed to send from this mailbox | Ask an Exchange administrator to run `Test-ServicePrincipalAuthorization` for Brigalow and the mailbox. A new permission can take two hours |
    | Microsoft 365 has no mailbox at that address | Check whether it was renamed or deleted |
    | The organisation that owns the mailbox hasn’t approved Brigalow’s email app | Ask that organisation’s administrator whether it was deleted from **Enterprise applications**. If so, they need to approve it again and repeat the Exchange steps |
    | Azure didn’t give Brigalow a sign-in token | Open a working session (*Azure Deployment Guide*, section 12) and run the app command again |
    | It didn’t accept Brigalow’s username or password | Get a new password from the feed’s owner. In a working session, run `deploy --stage feed-password --feed "<feed name>"` and type it in |
    | The feed’s password isn’t in Key Vault, or Key Vault doesn’t let Brigalow read it | Run the same command. It stores the password and gives Brigalow permission again |
    | There’s no collection at that address | Ask the feed’s owner whether it moved |
    | Brigalow couldn’t connect | Check that your firewall allows the address on the page |

3.  For email, choose **Send me a test email**. For a threat list, wait five minutes and refresh the page.

**Check it worked.** The **Email** page says **Working**, and the red box on **Threat lists** is gone. If email was down for more than a day, look at **Approvals**, **Users**, **Threat lists** and **Retention** for anything people weren’t told about in time. Check the **Audit log** for holds that were ended, too.

**Record.** How long it was down, and why.

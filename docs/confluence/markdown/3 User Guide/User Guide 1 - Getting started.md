# User Guide 1 - Getting started

## 1.1 What Brigalow is for

Your computers can be set to run only what your organisation has signed. Brigalow is where you get a PowerShell script checked and signed.

You can get these signed here too, if your organisation has turned them on:

- **Macros** in Word, Excel and PowerPoint files. See guides 7 and 8.
- **Programs and installers,** which end in `.exe`, `.dll`, `.ocx` or `.msi`. See guides 9 and 10.

A signature shows two things: your organisation accepted this file, and nobody has changed it since. On an Office file, it covers only the macros and forms. It isn’t a promise that the file can do no harm.

## 1.2 Who does what

Your role is shown beside your name, at the top right. You can have more than one.

| Role | What you can do |
|----|----|
| **Submitter** | Upload files and download the signed copies |
| **Approver** | Check risky scripts, and all Office macros, programs and installers. Approve or reject them, but never your own |
| **Auditor** | Read every upload and the audit log. Auditors can’t change anything |
| **Project administrator** | Create projects and signing policies |
| **Administrator** | Manage people and projects, and read the audit log |
| **Key custodian** | Manage signing keys. Custodians can’t upload or approve |

**If it says “in” and a project’s name,** such as *Approver in Payroll*, the role counts for that project only. Your organisation keeps teams apart. You see that project’s files, and files you sent yourself. Other teams don’t see yours. **Everywhere** means every project.

## 1.3 Sign in

1.  Open your organisation’s Brigalow address in a browser.
2.  Sign in with your work account, the way you do for email. If it uses multi-factor authentication, have your phone or passkey ready.
3.  You’ll see the **Overview** page.

![The Overview page for a script author](images/overview-author.png)

*Figure 1. The Overview page for a script author*

| You see | What it means | What to do |
|----|----|----|
| **You don’t have access yet** | You signed in, but nobody has given you a role | Ask your administrator. They’ll see your name under **Waiting for access** |
| **Sign-in didn’t finish** | It took more than five minutes, or the browser used the wrong account | Choose **Use a different account** and try again |
| The page won’t load | Your network may not be allowed to reach it | Connect to your work network or VPN, or ask your IT team |

![What you see if nobody has given you a role. It names the account you used](images/no-access.png)

*Figure 2. What you see if nobody has given you a role. It names the account you used*

You stay signed in for up to an hour. If you leave the page for 15 minutes, it locks, and you sign in again. Two minutes before, a box in the corner says so. Choose **Keep it open**, press a key or move the mouse, and it stays. The box then says **This page will stay open** for a few seconds, and goes. Nothing else on the page closes, and what you were typing stays. Your organisation may have chosen another time.

![The warning in the corner, two minutes before a page locks](images/lock-warning.png)

*Figure 3. The warning in the corner, two minutes before a page locks*

**Sign out** when you finish on a shared computer. That can sign you out of your other work sites in that browser too.

## 1.4 Find your way around

| Menu item | What’s there | Who sees it |
|----|----|----|
| **Overview** | What needs your attention, and recent uploads | Everyone |
| **Scripts** | Upload files of any kind, search for them and download signed copies | Everyone |
| **Approvals** | Files waiting for a decision. An orange number means some are waiting for you | Everyone |
| **Keys** and **Policies** | The signing keys, and the rules for using them | Key custodians, project administrators, administrators and auditors |
| **Users** | Who can use Brigalow | Administrators |
| **Audit log** | Who did what, and when | Administrators and auditors |
| **Sentinel**, **Splunk** or **SIEM** | Whether your security team’s system is getting a copy of the audit log | Administrators and auditors |
| **Threat lists** | Lists of harmful files and addresses that uploads are compared with | Administrators and auditors |
| **Email** | Whether Brigalow’s emails are getting through | Administrators and auditors |
| **Retention** | How long files are kept | Administrators and auditors |

If your roles are only in some projects, you won’t see the audit log and the pages below it, or **Users**. **Keys** and **Policies** show your projects’, if you’re an auditor or a project administrator there.

**Help** is at the top right of every page. It has short versions of these guides.

## 1.5 Emails you may get

If your organisation has turned on email, Brigalow writes to you when something needs you.

| If you | You get an email when |
|----|----|
| Review files | A file needs your decision, then a reminder if it’s still waiting and another before it closes. You also get one if somebody else’s approval stops counting |
| Upload files | A reviewer approves or rejects your file, or nobody decided in time |
| Send or review a folder | Files in it are waiting for you, once a day. Or your folder is finished |
| Uploaded or downloaded a file that’s now blocked | The daily check found something harmful in it, somebody stopped it, or a threat list names something in it. For a threat list, the email asks you not to run it for now, and not to delete it. A list can be wrong. If it turns out to be fine, you get another email |
| Look after a signed file | It’s stopped, a threat list names it, or it needs a reviewer. If your organisation asks owners whether files are still needed, you also hear two weeks before one is due, and when it is. All the files that are due together are in one email |
| Are given files to look after | An administrator handed you somebody else’s files. One email, however many there are |

Scripts that are signed automatically don’t send an email, because they only take a few minutes.

![An email to a reviewer](images/message.png)

*Figure 4. An email to a reviewer*

**You can’t approve from the email itself.** Choose **Read and decide**, sign in, read what’s there, then decide on its page.

**To check an email is real,** make sure its links go to the address you normally use for Brigalow. It never asks for your password or attaches a file. If you aren’t sure, open Brigalow yourself. Anything waiting for you is there too.

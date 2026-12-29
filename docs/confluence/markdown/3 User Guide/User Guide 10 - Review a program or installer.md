# User Guide 10 - Review a program or installer

## 10.1 Who this is for

Anyone with the **Approver** role. Guide 5 covers approving, rejecting and what to do about mistakes, and all of that works the same way here. This guide covers what’s different.

> **Warning:** Brigalow can’t run a program, and the checks can’t see everything it does. **Where it came from matters most,** so check that yourself.

## 10.2 Check it

1.  Open the file from **Approvals**.

    ![An installer waiting for a decision](images/program-review.png)

    *Figure 1. An installer waiting for a decision*

2.  Read what **The uploader says**, then check it yourself. Open the build, or ask the maker for the file’s SHA-256 and compare it with the one on the page. Don’t rely on a link you haven’t checked.

    ![What the uploader says, and what the file says about itself. Neither is proof](images/program-about.png)

    *Figure 2. What the uploader says, and what the file says about itself. Neither is proof*

3.  Look at **What the checks found**. Choose a place, such as **What it runs, line 1**, to jump to it.

4.  Read **What Brigalow can read in it**. For an installer, that’s the commands and scripts it runs, the services and files it installs, and the Windows settings it changes. For a program, it’s only the web addresses in it.

    ![What the checks found, and what the installer would do](images/program-findings.png)

    *Figure 3. What the checks found, and what the installer would do*

5.  Choose **download it to test**. The name ends in `.unsigned`, so it can’t start by accident. Take that off on a spare computer that isn’t connected to anything important, and try it there.

6.  Choose **Approve this installer** or **Reject this installer**. For other files, the buttons say **program**, **library** or **ActiveX control**.

> **Danger:** Don’t try it on your own computer. Nobody has approved it yet.

## 10.3 Ask yourself

- Do I know who made this, and have I checked that it’s really theirs?
- Do we need it, and is this the latest version?
- If it runs commands or scripts, do I understand what each one does?
- Did it do only what I expected when I tried it?
- Would I be comfortable with it on every computer that trusts our signature?

If the answer to any of these is no, reject it and say what would fix it.

## 10.4 What to look for

| The page says | Why it matters | Ask |
|----|----|----|
| Doesn’t say who made it | Most finished software names its maker | Who made it, and how do we know? |
| Says it’s from a well-known maker, but isn’t signed | Those makers sign their own programs, so it may be a fake | Can we get the signed one from the maker? |
| Runs something **with full control of the computer** | It can change anything | What does the command do, in plain words? |
| Runs a script that isn’t shown, or installs files from outside the installer | You can’t read it, or the signature doesn’t cover it | Can they put it inside the installer? |
| Installs a service, or starts something each time someone signs in | It keeps running after the installer finishes | Does it need to? |
| Adds a certificate for Windows to trust | Windows may then trust other things signed with it | Whose certificate is it, and why is it needed? |
| Is packed, or has extra data on the end | It can hide what’s inside. Some ordinary installers do this too | Is there a version that isn’t packed? |
| Can put code into other programs, or watch what people type | Attackers do this, and so do a few real tools | Why does this program need to? |
| Can use the internet | It can send information out, or fetch something later | What does it connect to? |

**Signing an installer doesn’t sign the files inside it.** Brigalow lists them, but doesn’t check whether they’re signed or what they do. Ask the people who made it.

Findings marked **Note** don’t change the result, such as a program that asks for administrator rights each time it starts.

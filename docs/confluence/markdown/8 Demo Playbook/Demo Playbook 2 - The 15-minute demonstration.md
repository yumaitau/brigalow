# Demo Playbook 2 - The 15-minute demonstration

## 2.1 Minute 0 to 2: the problem

> **Say:** “PowerShell is how we run a lot of our IT. It’s also a favourite of attackers, because it’s on every Windows computer. Right now, a computer can’t tell a script we wrote from one an attacker wrote. This fixes that.”

Show the **Overview** page as the script author.

![Overview](images/overview-author.png)

*Figure 1. Overview*

## 2.2 Minute 2 to 5: upload three scripts

1.  Open **Scripts**.
2.  Drag in all three files at once. Type `CHG0012345` as the ticket number.
3.  Choose **Check and sign**.

> **Say:** “I’m the author. I’ve just uploaded three scripts. Each one is being scanned for malware, read by a set of rules, then run inside a sealed computer with no network. That computer is deleted afterwards.”

While it runs, open the script you uploaded earlier.

## 2.3 Minute 5 to 7: the harmless one is signed

![Signed automatically](images/signed.png)

*Figure 2. Signed automatically*

> **Say:** “This one only reads and prints, so it was signed on its own. Nobody had to wait for anybody. My original hasn’t changed. I download this copy and use it.”

## 2.4 Minute 7 to 9: the dangerous one is blocked

Open `Get-Update.ps1`.

![Blocked, with the line that caused it](images/blocked.png)

*Figure 3. Blocked, with the line that caused it*

> **Say:** “This one downloads code and runs it. Nobody could check what it would really do, because that can change after we’ve looked. It’s blocked. An administrator can’t override it, and neither can I. But it tells me which line, and how to fix it.”

## 2.5 Minute 9 to 12: the risky one needs a second person

1.  Open `Restart-PrintSpooler.ps1` as the author. Point out that there’s no approve button.
2.  Switch to the reviewer’s window and open **Approvals**.
3.  Choose the script. Show the finding, then the source.

![The reviewer’s view](images/review.png)

*Figure 4. The reviewer’s view*

> **Say:** “Restarting a service isn’t wrong, but a person should look. It can’t be the author. If I reject it, I have to say why, and the author sees my reason and my name.”

4.  Choose **Approve this script**. It’s signed in a few seconds.

## 2.6 Minute 12 to 14: break the seal

On the Windows computer:

1.  Check the signed copy:

    ``` powershell
    Get-AuthenticodeSignature ".\Get-LargeFiles.ps1"
    ```

    It says `Valid`.

2.  Open the file, add a space to the comment, and save it.

3.  Run the same command again. It says `HashMismatch`.

4.  Try to run it. Windows refuses.

![Windows refuses a script that changed after it was signed. Below it is one that was never signed](images/group-policy-check-broken.png)

*Figure 5. Windows refuses a script that changed after it was signed. Below it is one that was never signed*

> **Say:** “I added one space. Windows noticed, and it won’t run this now.”

## 2.7 Minute 14 to 15: the record

Open **Audit log** as the administrator.

![Everything that just happened](images/audit-log.png)

*Figure 6. Everything that just happened*

> **Say:** “Everything we just did is here: who uploaded, what the checks said, who approved and when. Entries are linked, so a change shows when you compare it with the copy that goes to your security team in Sentinel.”

## 2.8 Three more minutes: Office macros

Add this if your audience uses macros and signing them is turned on at your site. The day before, make a workbook with a macro in it and save it as `.xlsm`. This one saves the sheet as a PDF:

``` vb
Sub SaveReport()
    ActiveSheet.ExportAsFixedFormat xlTypePDF, ThisWorkbook.Path & "\Report.pdf"
End Sub
```

1.  As the author, upload the workbook. Point out that every Office file goes to a reviewer, even when the checks find nothing.

2.  As the reviewer, open it from **Approvals**. Show the finding, the list of macros and the code.

    ![What the checks found, and the macros in the workbook](images/macro-findings.png)

    *Figure 7. What the checks found, and the macros in the workbook*

3.  Choose **Approve these macros**. Show that the signed file is ready.

4.  If you have a Windows computer set up with SOP 19, open your original, and the macro doesn’t run. Then open the signed copy, and it does. Clear the signed copy’s download mark first: right-click it, choose **Properties**, tick **Unblock** and choose **OK**.

> **Say:** “Macros are how a lot of attacks arrive, and most people can’t see what’s inside one. Brigalow opens the workbook up, points out the risky parts and shows a reviewer every line. Then it signs the macros and forms, not the rest of the workbook.”

Practise step 4 on the same computer first. We’ve tested it with Office 2024, and with Excel in Microsoft 365 Apps.

## 2.9 Three more minutes: an installer

Add this if your audience installs software from suppliers or builds its own, and signing programs is turned on at your site.

The day before, find an unsigned `.msi`. One your own team built is best. Upload it before the demonstration starts, because Brigalow checks an installer by itself and your scripts would have to wait.

1.  As the author, open **Scripts** and point to **Where did it come from?** Brigalow won’t accept a program or installer without an answer.

2.  As the reviewer, open the installer from **Approvals**. Show what the uploader said, then what the checks found and what the installer would do.

    ![What the checks found, and what the installer would do](images/program-findings.png)

    *Figure 8. What the checks found, and what the installer would do*

3.  Choose **Reject this installer** and give a reason, or approve it if you’ve really checked it.

4.  Show this picture of one that was blocked.

    ![An installer blocked for starting PowerShell with a hidden command](images/program-blocked.png)

    *Figure 9. An installer blocked for starting PowerShell with a hidden command*

> **Say:** “Nobody can read a finished program, so a person decides on every one. Brigalow asks where it came from, and shows the reviewer every command the installer would run. This one hid a command, so it was blocked, and nobody can override that.”

If someone asks what happens on the computer, say that Windows runs unsigned programs until you turn on App Control. *How Script Signing Works*, part 4, has the pictures.

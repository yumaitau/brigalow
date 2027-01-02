# User Guide 12 - Get a whole folder signed

## 12.1 Who this is for

Anyone with the **Submitter** role who has a lot of old scripts to sort out. Reviewers can start at *If you review them*.

You choose a folder, and Brigalow checks each file in it. One page shows what’s signed, what needs a reviewer, what was blocked and what was left out. You get the signed copies back together, with a report.

## 12.2 Before you start

- **Use a computer that can open the folder.** A shared drive works too.
- **Take out any passwords.** Old scripts often have some. Reviewers, auditors and administrators can read what you send.
- **Warn your reviewers if it’s a big folder.** Each risky file needs its own decision, and each one has a time limit.

Your own files are never changed.

| Limit | Amount |
|----|----|
| Files in one folder, including the folders inside it | 1,000 |
| Size of each file | 20 MB |
| Files from folders being checked at once | 4 of the 6 places on Azure, so nobody else has to wait for yours |

If yours is bigger, send the folders inside it one at a time, or use a script (see *Without a browser*).

## 12.3 Send the folder

1.  Choose **Scripts** in the menu, then **Folders**.

2.  Choose **Choose a folder** and pick yours.

    ![Brigalow counts what it can check before it sends anything](images/folder-choose.png)

    *Figure 1. Brigalow counts what it can check before it sends anything*

3.  Your browser may ask if you want to upload every file. Agree. Only the kinds Brigalow can check are sent.

4.  Read how many files it found. If your team uses tickets, type the number.

5.  Choose **Send and check**.

6.  Keep the page open and your computer awake until everything is sent. Brigalow takes about 40 files, then waits for some to be checked before it takes more. In our test on Azure, 120 small scripts took about half an hour.

If it stops, open the folder in Brigalow and choose the same folder again. It carries on from there.

**A big folder can take longer than you can stay signed in.** That’s an hour, however much you use the page. When it ends, the page says how many files were sent. Nothing you sent is lost:

1.  Choose **Sign in and carry on**. After you’ve signed in, you’re on the folder’s page.
2.  Under **Send this folder again**, choose the same folder.
3.  Choose **Send what’s new**. It carries on where it stopped.

To get the most out of an hour, sign out and in again just before you start. For hundreds of files, `Send-ForSigning.ps1` can sign in again by itself (see *Without a browser*).

While files are being sent, the page doesn’t lock. Lock your computer if you walk away.

## 12.4 Read the result

Once everything is sent, you can close the page. If your organisation has turned on email, you get one message at the end.

![A finished folder. Three of four files are signed, and one that Brigalow can’t sign was left out. The vendor’s own signed file doesn’t count](images/folder-result.png)

*Figure 2. A finished folder. Three of four files are signed, and one that Brigalow can’t sign was left out. The vendor’s own signed file doesn’t count*

| Group | What it means | What to do |
|----|----|----|
| **Needs review** | It could change something, so a person has to decide. Office files may need more people than scripts, and each file’s page says so | Wait for a reviewer. You can’t approve your own |
| **In progress** | It’s being checked, or waiting its turn | Nothing |
| **Signed** | The checks found nothing risky, or a reviewer approved it | Download the signed copy |
| **Not signed** | It was blocked, rejected or withdrawn, nobody decided in time, or the checks couldn’t finish | Open it to see why. Fix the original, or stop using it |
| **Left out** | Brigalow didn’t check it. It may be already signed, too big, or a kind Brigalow doesn’t sign, such as `.bat`, `.vbs` or `.xls` files, Access databases and Python | Read the reason beside it. It says what to do about that kind |

> **Warning:** **Left out doesn’t mean safe.** Brigalow hasn’t looked inside those files. It lists an Access, Outlook, Visio or Project file because it may have macros, not because it does. Files of other kinds, such as ordinary documents and pictures, aren’t listed at all.

If two files have the same name and are exactly the same inside, Brigalow checks and signs them once, and gives you both back.

**If two paths differ only in capital letters,** such as `Print/Get-Report.ps1` and `print/get-report.ps1`, Brigalow takes the first and leaves out the other. Linux and Git keep both, but Windows can’t, so one would replace the other when you extract the signed copies. Rename one, then send them as a new folder.

## 12.5 If a signed script needs one that wasn’t signed

Scripts in a project often load each other. If one of them was rejected, blocked or left out, a signed script that loads it stops part way on a computer that only runs signed scripts. What it did until then stays done.

Once every file has a result, the folder’s page lists the scripts you can’t roll out yet, and which file each one needs. So do the script’s own page and the report. It follows a chain, too: if `Deploy.ps1` loads `Step02.ps1`, and that loads a module that was rejected, both are listed.

![Signed scripts that need a file that wasn’t signed](images/folder-unmet.png)

*Figure 3. Signed scripts that need a file that wasn’t signed*

1.  Open the file that isn’t signed, and read why.
2.  Fix it and send the folder again, or take out the line that loads it.
3.  Roll the project out when the warning is gone. The other signed files in the folder can go out before that, if they’re useful by themselves.

It counts scripts that are loaded with a dot, started with `&`, `powershell -File`, `Start-Process` or as a job, and modules. A name in a comment doesn’t count.

**Sometimes it can’t tell.** A script may start something whose name isn’t written in it, such as `Start-Process $tool`. While other files in the folder aren’t signed, the page lists those scripts too, under **Brigalow can’t tell**. Ask whoever wrote the script, or try it.

![Scripts that Brigalow can’t tell about](images/folder-hidden.png)

*Figure 4. Scripts that Brigalow can’t tell about*

**Try the whole project on one test computer first, whatever the page says.** Brigalow doesn’t know about a file that isn’t in the folder, or one that a program starts.

### If it says that an older version checked some files

Before version 1.102, the checks only noted **that** a script starts something with `Start-Process`, as a job or in another copy of PowerShell. They didn’t note **what**. So for those scripts, Brigalow can’t say whether they need a file that isn’t signed. While other files in the folder aren’t signed, the folder’s page names them, and so do the script’s own page and the report.

![An older version checked two of these files](images/folder-older.png)

*Figure 5. An older version checked two of these files*

**It may be nothing.** Brigalow has only kept which version checked a file since 1.103, so it also names some that 1.102 checked properly.

- **You can wait.** Brigalow reads signed files again every day. After an upgrade, it gets to them all within about a day, and the notice goes away or turns into a clear answer.
- **A reviewer can have it done now.** Choose **Check them again now** on the folder’s page, or **Check it again now** on one script’s page. It takes a few minutes, or longer if people’s uploads are waiting. You need to be one of the project’s reviewers.
- **Nothing that was decided changes.** Brigalow only reads the files, and never runs them. The signature, the approval and what the first checks found stay as they are. It’s the same look as every day, so if it finds something harmful, the file is blocked, as it would have been that night.
- **If it says that the last try didn’t finish,** the part that checks files was busy or broken. Choose the button again later. Brigalow also tries again by itself.
- **If it says that the script sandbox is too old,** your administrator has to build its image again (SOP 12). Until then, no check can say more.
- **If Brigalow has deleted its copy,** it can’t read it again. Send the folder again if you still need those files.

## 12.6 Use the signed copies

1.  On the folder’s page, download the signed copies. They come as a `.zip` file with the same folders inside. **If it doesn’t have everything, the name says so,** such as `Contoso.Tools - only 3 of 5 signed.zip`. It has whatever is signed when you choose the button, even if the page is older than that. A folder with more than 250 signed files, or over 100 MB of them, has several `.zip` files. Each name says which ones are in it, such as `Contoso.Tools - only 250 of 600 signed (251 to 500).zip`, and you need them all. Files that somebody else had signed already aren’t counted. Don’t give one with **only** in its name to anybody as the finished module: with `AllSigned` on, Windows won’t load it.

2.  In File Explorer, right-click the `.zip` file and choose **Properties**. If there’s an **Unblock** box, tick it, then choose **OK**.

    ![Tick Unblock before you extract](images/folders-zip-unblock.png)

    *Figure 6. Tick Unblock before you extract*

    You can skip this for scripts. In our test they ran either way. But without it, Windows marks every file inside as coming from the internet, and Office opens files like that in Protected View.

3.  Choose **Extract all**, pick a new, empty folder, then choose **Extract**.

    ![Extract to a new folder](images/folders-zip-extract.png)

    *Figure 7. Extract to a new folder*

4.  Open PowerShell in the new folder and try a few scripts. This lists the signature on every one:

    ``` powershell
    Get-ChildItem -Recurse -Filter *.ps1 | Get-AuthenticodeSignature | Format-Table Status, Path
    ```

    ![Every signature is valid, and a signed script runs](images/folders-zip-check-and-run.png)

    *Figure 8. Every signature is valid, and a signed script runs*

    If any says something other than `Valid`, see guide 6. When you’re happy, copy the signed files over the old ones.

5.  Keep your originals somewhere separate. You need them to make changes later.

> **Warning:** Don’t delete the old folder. The `.zip` has only the signed files, so everything else would be lost.

**Download the report (.csv)** gives you a list of every file, what the checks found and what happened to it. It opens in Excel, and is useful evidence for an assessor.

## 12.7 Fix some and send them again

1.  Change the files in the same folder.
2.  Open the folder in Brigalow, and choose **Send this folder again** at the bottom.
3.  Choose the same folder, then **Send what’s new**.

Files that haven’t changed aren’t sent again, unless they were left out, couldn’t be finished or nobody reviewed them in time. Signed copies you’ve put back are skipped.

**If the page that was sending them closed,** open the folder and choose **Send this folder again**. It carries on with the rest, and nothing is sent twice.

You can’t replace a file while someone is still reviewing it. Open the old one and choose **Withdraw this script** first, or wait for their decision.

## 12.8 Without a browser

For thousands of files, or a folder that needs checking every week, use `Send-ForSigning.ps1`. It sends everything, splits a big folder into parts of 1,000, and saves each signed copy in the same place under a new folder. Your originals stay as they are.

1.  Ask your administrator for the script, and for the IDs of your organisation, your project and Brigalow’s app in Microsoft Entra.

2.  Install the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli-windows) if you don’t have it. The script uses it to sign in as you, so there’s no password to look after.

3.  Open PowerShell in the folder with the script. Sign in, then send the folder:

    ``` powershell
    az login --allow-no-subscriptions --scope api://<app ID>/cli

    .\Send-ForSigning.ps1 -Folder D:\ToSign -SignedFolder D:\Signed `
      -Server https://brigalow.example.gov.au -Application <app ID> `
      -Organisation <organisation ID> -Project <project ID>
    ```

4.  Leave it running. It stops once every file has been checked, and says how many need a reviewer.

    ![When it finishes. This one used a token, and we’ve covered our address and IDs](images/folders-send-console.png)

    *Figure 9. When it finishes. This one used a token, and we’ve covered our address and IDs*

5.  When the reviewers have decided, run the same command again. It collects what they approved, and sends anything new or changed.

`Signing results.csv` in the new folder lists every file, what happened to it and why. Check that Windows accepts the signed copies, as in guide 6:

![Windows says each signed copy is valid](images/folders-send-valid.png)

*Figure 10. Windows says each signed copy is valid*

You can also watch in Brigalow, under **Scripts**, then **Folders**.

If Brigalow isn’t available, it keeps trying for five minutes. If it stops part way, or you close it, run the same command again. Nothing is sent twice.

**If you can’t use the Azure CLI,** your administrator can give you an API token instead. Leave out `-Application`, and paste the token when it asks. Treat it like a password. A folder sent that way belongs to the token, so you can’t open it on the website.

## 12.9 If you review them

1.  Open **Approvals**. A folder with several files waiting shows once, with how many. Choose its name.
2.  Choose **Review the next file**. Read it and decide, as in guide 5.
3.  The button at the top then takes you to the next one.

There’s no way to approve several at once, on purpose. By email, you get one message a day about a folder, not one for each file, and another before the first one closes.

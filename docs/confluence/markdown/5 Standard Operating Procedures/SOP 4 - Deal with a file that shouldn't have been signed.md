# SOP 4 - Deal with a file that shouldn't have been signed

| Procedure |  |
|----|----|
| Purpose | Limit the harm from a signed script, macro, program or installer that turns out to be wrong or malicious |
| Who | Administrator and the security team |
| When | Straight away |
| Time | Depends on how far it has spread |

A signed file keeps working wherever it is, even if you block whoever uploaded it. So stop it in Brigalow first, then on the computers.

**If your teams each see only their own files, an administrator has to do this.** An approver in a team can’t stop another team’s copy of a harmful file. Brigalow tells them **You can’t stop this one**, and nothing is stopped, not even their own copy. When an administrator stops any one of them, every copy is stopped, in every team.

1.  Open the file’s page. **If all you have is a copy from a computer,** run this in PowerShell, then open **Scripts**, choose **Signed files** and search for the result:

    ``` powershell
    (Get-FileHash -Algorithm SHA256 -Path .\Example.ps1).Hash
    ```

    It finds the original or the signed copy, unless someone has changed the file since. **Finding nothing doesn’t prove that Brigalow didn’t sign it.** Search for its name as well.

    At the bottom of the file’s page, choose **Stop this file** and say why. Nobody can download it after that. Administrators, its owner, whoever uploaded it and everybody who downloaded it get an email that says not to run it. It has your name and your reason, except for people who can’t open the file any more, because they’ve changed teams or lost their role. You can’t undo this, and Brigalow won’t sign the same file again. **If you stop the wrong one,** tell its author. They change something in it, such as a comment, upload it again and replace the old copies. Write to the people who got the email, because nothing takes it back. Note the file’s name, who uploaded it, who approved it and when. For a program or installer, note what **The uploader says** too.

    ![A signed script’s page](images/signed.png)

    *Figure 1. A signed script’s page*

    **Then deal with its other versions.** Stopping a file doesn’t stop an earlier or later version of it. If there are any, the page says **other files with this name are still signed**. Choose **See every version**, open each one, and stop those with the same problem.

    **Then look for its code under other names.** On the stopped file’s page, choose **Find files with this code**. It lists every signed file that has all of this one’s code, or nothing but some of it, whatever it’s called and whoever sent it. Comments and spacing don’t count. **Now blocked** beside a name means that one’s already stopped. Open each of the others, and stop it if it has the same problem. **Download for Excel** has who uploaded and approved each one, for your report.

    ![Every signed file with the same code, under any name](images/same-code.png)

    *Figure 2. Every signed file with the same code, under any name*

    **If only a few of its lines are harmful, search for those too.** Someone may have put them in a script whose other code is different, and the first list leaves that out. Note the lines’ numbers on the stopped file’s page. Then, on the list, type them under **Only these lines**, such as `12` or `3, 12-14`, and choose **Search**. It finds every signed file that has all of those lines, whatever else is in it. Choose the lines that do the harm, and as few as you can: every line you add has to be there too. If it says **Brigalow didn’t look**, the numbers aren’t in that file, or the lines are comments or in most scripts. For an Office file, you can only search for all of its code. That isn’t a clean result, so choose others.

    ![Every signed file with one harmful line, whatever else is in it](images/same-lines.png)

    *Figure 3. Every signed file with one harmful line, whatever else is in it*

    If the list says there wasn’t time to look inside every file, or the spreadsheet can’t be made, search by name and ticket for the older ones. It can’t find a script that was rewritten, is bigger than 256 KB, or that Brigalow has deleted. It doesn’t look inside programs. So search **Signed files** for the ticket number and the author too.

    ![Other versions are still signed](images/other-versions.png)

    *Figure 4. Other versions are still signed*

2.  On the file’s page, choose **See who downloaded it**. It lists each person and when, and has the fingerprint of the signed copy, which is the one on people’s computers. The one on the file’s page belongs to the unsigned original.

    ![Who downloaded a file, and the fingerprint to look for](images/downloads.png)

    *Figure 5. Who downloaded a file, and the fingerprint to look for*

    **If several files are affected,** you don’t have to open each one. On the list from step 1, choose **Download for Excel**. The column **Downloaded by** has everybody who has each file, with their addresses, and each build. For when they did, open the file’s page. It can’t show copies that people passed on to each other.

    Everybody on that list has had an email, if email is set up and they still have access. **Tell the others yourself,** and whoever looks after a build that’s on it.

3.  Tell your security team. Ask them to look for that fingerprint on computers. For a shared folder, `Get-SigningReport.ps1` with `-SignedFiles` finds every copy that’s been blocked (*Administrator Guide*, guide 5). **For an Office file, look for its name as well,** because the fingerprint changes as soon as someone saves the file. **For an installer, look for what it installed too.** Its page lists the files, services and settings.

4.  Look everywhere a signed copy might be:

    - shared folders and people’s **Downloads** folders
    - software deployment tools, and the images you build computers from
    - USB drives, email and backups
    - installers built with the signed program inside

5.  Choose how to stop it:

    | Option | Stops | Side effects |
    |----|----|----|
    | Delete the file where it was shared | Honest use | Copies elsewhere still run |
    | Send out Brigalow’s block list, as below | Programs on the list don’t run, and installers don’t install. A script still runs, but restricted, so delete it as well. It doesn’t stop Office files | None, if only programs and installers are on the list. If a script is, what people type into PowerShell is restricted too, unless App Control already does that |
    | Stop trusting the signing certificate (SOP 9) | Everything signed with that key. Programs and installers stop only where App Control is on | Every other signed file stops too |

    **For an installer,** blocking it only stops new installs, so uninstall it wherever it’s already on.

    **To use the block list.** It needs Windows 10 version 1903, Windows Server 2022, or later. It works beside the App Control policy you already have.

    1.  Open **Scripts**, choose **Signed files**, then **Now blocked**. Choose **Download the block list**. You need to be an administrator or auditor.

    2.  On one test computer, open Windows PowerShell as an administrator, in the folder with the list, and run:

        ``` powershell
        [xml] $list = Get-Content .\brigalow-block-list.xml
        $id = $list.SiPolicy.PolicyID
        ConvertFrom-CIPolicy .\brigalow-block-list.xml ".\$id.cip"
        CiTool --update-policy ".\$id.cip"
        ```

        When it says **Operation Successful**, press Enter. `CiTool` comes with Windows 11 version 22H2, Windows Server 2025, and later. On older ones, copy the `.cip` file to `C:\Windows\System32\CodeIntegrity\CiPolicies\Active` and restart. ![Loading the list on Windows Server 2025. It says Operation Successful](images/block-list-load-list.png)

    3.  Check that the file doesn’t run, or that a script is restricted, and that your other tools still work. This is what people see:

        ![A program on the list doesn’t run](images/block-list-program-refused.png)

        *Figure 6. A program on the list doesn’t run*

        ![An installer on the list doesn’t install](images/block-list-installer-refused.png)

        *Figure 7. An installer on the list doesn’t install*

    4.  Send the `.cip` file to the rest with Intune, or the tool you use for App Control. Group Policy can’t send a second policy.

    Download and send a new list whenever something else is blocked. It replaces the old one. To take it away, run `CiTool --remove-policy $id`.

6.  If a malicious program or installer has already run on a computer, treat that computer as compromised. Stopping the file doesn’t undo what it did.

7.  Work out how it got through. If a reviewer missed it, talk about what to look for. If the checks missed it, tell whoever supports Brigalow for you, without including anything sensitive.

**What stops it being signed again.** Brigalow blocks the same file. A script or Office file with all of the stopped one’s code in it, whatever it’s called, goes to a reviewer, who’s told what was stopped and why. If a reviewer who’s been told approves it, that exact file isn’t asked about again. **Somebody who rewrites even one line gets past this,** so tell your reviewers what to look for.

**Check it worked.** The file no longer runs on a test computer that has the change.

**Record.** An incident report with the fingerprint of the signed copy, who downloaded it, where it came from, the people involved, the computers affected, and what was done.

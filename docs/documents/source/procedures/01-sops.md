# Give someone access

::: card
| Procedure | |
|---|---|
| Purpose | Let a new person use Brigalow with the least access they need |
| Who | Administrator |
| When | A manager asks, with a ticket |
| Time | 5 minutes |
:::

**Before you start.** Check the request says which role they need, what types of file they'll upload and who approved it. If they need **Approver** or **Administrator**, check that your security team agrees.

**If you manage access with groups**

1. In Microsoft Entra ID, add the person to the matching group.
2. Ask them to open Brigalow and sign in.
3. For a submitter, open their page on **Users** and untick any type of file they shouldn't upload. A group can't set that, and every type is ticked to start with.

**If you manage access in Brigalow**

1. Ask the person to open Brigalow and sign in once. They'll see **You don't have access yet**.
2. Open **Users** and find them under **Waiting for access**.

   ![People waiting for access are at the top of the Users page](images/users.png){.part}

3. Check that the sign-in name is the right person, not just the display name. Two people can share a name.
4. Choose their name and tick the roles in the request.

   ![Choosing someone's roles](images/user.png){.part}

5. For a submitter, untick any type of file they shouldn't upload. Leave **Office files with macros** and **Programs and installers** ticked only if the request asks for them.
6. Choose **Save access** and ask them to sign in again.

**Check it worked.** Their page on **Users** shows the right roles and types of file, and they can open what they need.

**Record.** The ticket number. Brigalow records who gave the access and when.

# Change or remove a role

::: card
| Procedure | |
|---|---|
| Purpose | Keep people's access matched to their job |
| Who | Administrator, plus whoever manages Entra ID groups |
| When | Someone changes job, or a review finds access they don't need |
| Time | 5 minutes |
:::

1. Open **Users** and choose their name.
2. For a role with a **tick box**, tick or untick it and choose **Save access**. The types of file they can upload are on the same page.
3. For a role with a **padlock**, choose the link to its group, change the members there, then come back and choose **Only sign them out**. Even if you forget that, they can't approve anything once Microsoft has noticed the change, but they could go on reading for up to an hour.

   ![A role from a group has a padlock. A role given in Brigalow has a tick box](images/user.png){.part}

4. Ask them to sign in again.
5. Open their page once more. If a role you took out of a group now has a tick box, it was given in Brigalow as well. Untick it and save.
6. **Before you take away somebody's Administrator role,** look at whether their page says that API tokens they made still work. Those stop with the role, and so does every build that uses one. Find out what uses each: ask them, or choose **See what it did** beside it on **Users**. If one is still needed, make a new one from your own account and put it in place first. If you only took them out of the group in Entra ID, their tokens go on working until Brigalow hears about it, so turn off any that are left (*Administrator Guide*, "Turn a token off").
7. **If they should never have had the role,** check what they did with it. On their page, choose **See their signed files**. It lists files they sent and files they approved, and **Approved by** says which is which. Have another approver read each one they approved, and stop any that isn't fine (SOP 4). If they were an administrator, choose **See their activity** too, and look at **Sign-ins and access** and **Keys and settings**.

**Check it worked.** Their page shows only the roles they should have.

**Record.** The ticket number.

::: note
You can't change your own access. Ask another administrator.
:::

# Block someone who has left

::: card
| Procedure | |
|---|---|
| Purpose | Stop someone using Brigalow straight away |
| Who | Administrator |
| When | On the day someone leaves, or as soon as an account may be compromised |
| Time | 2 minutes |
:::

1. **Start here, not in Entra ID.** Only blocking them in Brigalow stops their approvals straight away. Open **Users** and choose their name. If it says that API tokens they made still work, blocking stops those too, and anything that uses them. Unless the account may be compromised, replace the ones that are needed first, as in step 6 of SOP 2.
2. Under **Remove or pause access**, choose the red **Block** button with their name on it.
3. Remove them from the Brigalow groups in Entra ID. **That isn't enough by itself.** Brigalow only hears about it when they sign in. Until then they stay on the list of approvers, and an approval they've given counts for up to 12 hours after they last signed in.
4. Open **Approvals**. If anything was waiting only for them, ask another approver to look, or ask the author to upload it again. If your files need two approvals, one they've already given stops counting, and someone else has to give it.
5. **If they were in a team,** do SOP 33 as well. Blocking them is the same, but the team may now have nobody who can approve.
6. If their page says that they look after signed files, hand those to somebody else (SOP 29). It can wait a day. Until then, only administrators and the people who downloaded a file hear if it's stopped.

**Check it worked.** Their page says they're blocked. They're signed out at once, and API tokens they made have stopped working.

![A blocked person's page](images/user-blocked.png){.part}

**If they were an administrator, or looked after the server,** blocking them isn't enough. Do SOP 26 as well, the same day.

**How long each way in stays open, at most:**

| Way in | If you block them in Brigalow | If you only take them out of the group in Entra ID |
|---|---|---|
| A browser they're signed in with | Closed at once | 15 minutes without use, if your site locks sessions. Otherwise one hour. Approving, and giving anyone access on the **Users** page, stop after 5 minutes, or as soon as Microsoft notices if that takes longer. **An administrator can go on making policies and API tokens with commands for the whole hour** |
| An approval they've given on a file that needs two | Stops counting at once | 12 hours after they last signed in |
| An API token they made as an administrator | Closed at once | **30 days from when it was made,** unless they sign in again. Brigalow only hears about a group when somebody signs in |
| A build that needs no token | Stays open. It belongs to the repository, not to a person | Stays open. SOP 27 cuts it off |
| A signed file they already have | Goes on working. SOP 4 stops one | The same |

That's why blocking comes first. To prove that it's closed, look at their page: it says **Blocked**, and doesn't mention API tokens. Tokens of somebody who only lost the role are still listed on **Users**, as not working now. Turn those off too, so that they can't come back with the role.

**If their account was compromised,** also:

1. Open **Audit log**, search for their name, choose **Filter**, and set **From** to the last time you're sure it was really them. Then choose **Show**.
2. On their page, choose **See their signed files**. It lists every signed file they uploaded or approved, and says which. Treat each approval as suspect and follow SOP 4. To see files that weren't signed, search for their name in **Scripts**.

**Record.** The ticket or incident number, and the list of files if you made one.

# Deal with a file that shouldn't have been signed

::: card
| Procedure | |
|---|---|
| Purpose | Limit the harm from a signed script, macro, program or installer that turns out to be wrong or malicious |
| Who | Administrator and the security team |
| When | Straight away |
| Time | Depends on how far it has spread |
:::

A signed file keeps working wherever it is, even if you block whoever uploaded it. So stop it in Brigalow first, then on the computers.

**If your teams each see only their own files, an administrator has to do this.** An approver in a team can't stop another team's copy of a harmful file. Brigalow tells them **You can't stop this one**, and nothing is stopped, not even their own copy. When an administrator stops any one of them, every copy is stopped, in every team.

1. Open the file's page. **If all you have is a copy from a computer,** run this in PowerShell, then open **Scripts**, choose **Signed files** and search for the result:

   ```powershell
   (Get-FileHash -Algorithm SHA256 -Path .\Example.ps1).Hash
   ```

   It finds the original or the signed copy, unless someone has changed the file since. **Finding nothing doesn't prove that Brigalow didn't sign it.** Search for its name as well.

   At the bottom of the file's page, choose **Stop this file** and say why. Nobody can download it after that. Administrators, its owner, whoever uploaded it and everybody who downloaded it get an email that says not to run it. It has your name and your reason, except for people who can't open the file any more, because they've changed teams or lost their role. You can't undo this, and Brigalow won't sign the same file again. **If you stop the wrong one,** tell its author. They change something in it, such as a comment, upload it again and replace the old copies. Write to the people who got the email, because nothing takes it back. Note the file's name, who uploaded it, who approved it and when. For a program or installer, note what **The uploader says** too.

   ![A signed script's page](images/signed.png){.part}

   **Then deal with its other versions.** Stopping a file doesn't stop an earlier or later version of it. If there are any, the page says **other files with this name are still signed**. Choose **See every version**, open each one, and stop those with the same problem. 

   **Then look for its code under other names.** On the stopped file's page, choose **Find files with this code**. It lists every signed file that has all of this one's code, or nothing but some of it, whatever it's called and whoever sent it. Comments and spacing don't count. **Now blocked** beside a name means that one's already stopped. Open each of the others, and stop it if it has the same problem. **Download for Excel** has who uploaded and approved each one, for your report.

   ![Every signed file with the same code, under any name](images/same-code.png){.part}

   **If only a few of its lines are harmful, search for those too.** Someone may have put them in a script whose other code is different, and the first list leaves that out. Note the lines' numbers on the stopped file's page. Then, on the list, type them under **Only these lines**, such as `12` or `3, 12-14`, and choose **Search**. It finds every signed file that has all of those lines, whatever else is in it. Choose the lines that do the harm, and as few as you can: every line you add has to be there too. If it says **Brigalow didn't look**, the numbers aren't in that file, or the lines are comments or in most scripts. For an Office file, you can only search for all of its code. That isn't a clean result, so choose others.

   ![Every signed file with one harmful line, whatever else is in it](images/same-lines.png){.part}

   If the list says there wasn't time to look inside every file, or the spreadsheet can't be made, search by name and ticket for the older ones. It can't find a script that was rewritten, is bigger than 256 KB, or that Brigalow has deleted. It doesn't look inside programs. So search **Signed files** for the ticket number and the author too.

   ![Other versions are still signed](images/other-versions.png){.part}

2. On the file's page, choose **See who downloaded it**. It lists each person and when, and has the fingerprint of the signed copy, which is the one on people's computers. The one on the file's page belongs to the unsigned original.

   ![Who downloaded a file, and the fingerprint to look for](images/downloads.png)

   **If several files are affected,** you don't have to open each one. On the list from step 1, choose **Download for Excel**. The column **Downloaded by** has everybody who has each file, with their addresses, and each build. For when they did, open the file's page. It can't show copies that people passed on to each other.

   Everybody on that list has had an email, if email is set up and they still have access. **Tell the others yourself,** and whoever looks after a build that's on it.
3. Tell your security team. Ask them to look for that fingerprint on computers. For a shared folder, `Get-SigningReport.ps1` with `-SignedFiles` finds every copy that's been blocked (*Administrator Guide*, guide 5). **For an Office file, look for its name as well,** because the fingerprint changes as soon as someone saves the file. **For an installer, look for what it installed too.** Its page lists the files, services and settings.
4. Look everywhere a signed copy might be:
   - shared folders and people's **Downloads** folders
   - software deployment tools, and the images you build computers from
   - USB drives, email and backups
   - installers built with the signed program inside
5. Choose how to stop it:

   | Option | Stops | Side effects |
   |---|---|---|
   | Delete the file where it was shared | Honest use | Copies elsewhere still run |
   | Send out Brigalow's block list, as below | Programs on the list don't run, and installers don't install. A script still runs, but restricted, so delete it as well. It doesn't stop Office files | None, if only programs and installers are on the list. If a script is, what people type into PowerShell is restricted too, unless App Control already does that |
   | Stop trusting the signing certificate (SOP 9) | Everything signed with that key. Programs and installers stop only where App Control is on | Every other signed file stops too |

   **For an installer,** blocking it only stops new installs, so uninstall it wherever it's already on.

   **To use the block list.** It needs Windows 10 version 1903, Windows Server 2022, or later. It works beside the App Control policy you already have.

   1. Open **Scripts**, choose **Signed files**, then **Now blocked**. Choose **Download the block list**. You need to be an administrator or auditor.
   2. On one test computer, open Windows PowerShell as an administrator, in the folder with the list, and run:

      ```powershell
      [xml] $list = Get-Content .\brigalow-block-list.xml
      $id = $list.SiPolicy.PolicyID
      ConvertFrom-CIPolicy .\brigalow-block-list.xml ".\$id.cip"
      CiTool --update-policy ".\$id.cip"
      ```

      When it says **Operation Successful**, press Enter. `CiTool` comes with Windows 11 version 22H2, Windows Server 2025, and later. On older ones, copy the `.cip` file to `C:\Windows\System32\CodeIntegrity\CiPolicies\Active` and restart.
      ![Loading the list on Windows Server 2025. It says Operation Successful](../proof/block-list/load-list.png)
   3. Check that the file doesn't run, or that a script is restricted, and that your other tools still work. This is what people see:

      ![A program on the list doesn't run](../proof/block-list/program-refused.png){.part}

      ![An installer on the list doesn't install](../proof/block-list/installer-refused.png){.part}
   4. Send the `.cip` file to the rest with Intune, or the tool you use for App Control. Group Policy can't send a second policy.

   Download and send a new list whenever something else is blocked. It replaces the old one. To take it away, run `CiTool --remove-policy $id`.

6. If a malicious program or installer has already run on a computer, treat that computer as compromised. Stopping the file doesn't undo what it did.
7. Work out how it got through. If a reviewer missed it, talk about what to look for. If the checks missed it, tell whoever supports Brigalow for you, without including anything sensitive.

**What stops it being signed again.** Brigalow blocks the same file. A script or Office file with all of the stopped one's code in it, whatever it's called, goes to a reviewer, who's told what was stopped and why. If a reviewer who's been told approves it, that exact file isn't asked about again. **Somebody who rewrites even one line gets past this,** so tell your reviewers what to look for.

**Check it worked.** The file no longer runs on a test computer that has the change.

**Record.** An incident report with the fingerprint of the signed copy, who downloaded it, where it came from, the people involved, the computers affected, and what was done.

# Review who has access

::: card
| Procedure | |
|---|---|
| Purpose | Find access people no longer need |
| Who | Administrator, with the system owner |
| When | Every three months |
| Time | 30 minutes |
:::

1. Open **Users** and choose **Download for Excel**. It lists everyone who has ever signed in, with their roles and where each came from, the types of file they can upload, how many working API tokens they've made, when they last signed in, and who last changed their access.

   ![Everyone with a role, and where it came from](images/users.png){.part}

2. In Entra ID, open the key custodians' group and list its members. Custodians don't all appear on the **Users** page until they sign in.
3. With the system owner, go through the list and ask:
   - Do they still work here, in the same job?
   - Have they used it in the last three months? Sort the list by **Days since then**.
   - Does each submitter still need every type of file they can upload? Look hardest at programs and installers.
   - **If you keep teams apart,** is everybody who sees every project's files meant to? **Whose files they can see** says **Every project** for them, and **Users** lists them above the people. That's only who has signed in. **Users** also names the groups that give such a role, so go through the members of each one in your sign-in service.
   - Does **Users** say **Check who has these roles**? It shows if anyone is both an administrator and a key custodian, or if there's only one administrator or approver. It also shows if somebody else signs in with a leaver's address now. Put those right.
4. Change or block people with SOPs 2 and 3.
5. **See who approves whom.** Open **Scripts**, **Signed files**, then **Who approves whom**. It shows how often each reviewer approved each author in the last 90 days, how often it went the other way, and how many were approved within a minute of being ready.

   ![Who approves whom](images/who-approves.png){.part}

   Two people who nearly always approve each other's files may be fine in a small team, but ask. Then open a few of their longer files. Could anybody have read them in that time? **Brigalow can't tell whether a reviewer really read something,** or that two accounts belong to one person. If that worries you, make a review policy that needs two approvals (SOP 7).

   For another period, or to count something else, use **Download for Excel** on **Signed files**.
6. **See whether a rule was loosened for a while.** Open **Audit log**, choose **Keys and settings**, then **Filter**, set **From** to the last review, and choose **Show**. Ask about every new policy, and every **Started with different rules** you can't match with a change. Somebody who loosens a rule and puts it back leaves two of those. If you find that, look in **Signed files** at what was signed in between.

   **Then look for approvers who only had the role for a moment.** In the spreadsheet from **Signed files**, filter the column **Approvers who got or lost the role within a week** for anything that isn't empty. Ask about each one you can't match with somebody starting, leaving or covering. It doesn't show roles from a group, so check who joined the approvers' group in Entra ID's audit log too.
7. Look for API tokens nobody needs. **Users** lists the ones that still work under **API tokens**, with who made each one, when it was last used and when it stops working. **See what it did** shows the files it sent, which usually tells you what uses it. If **Last used** says **Not since the last update**, Brigalow doesn't know about earlier use, so always look there first. To turn one off, see the *Administrator Guide*, guide 12.
8. If pipelines use Brigalow, check that each one's branch is still protected, and that nobody can bypass that (*Administrator Guide*, guide 12). GitHub and GitLab only tell Brigalow that there's some protection, and Azure DevOps doesn't even say that.

**Check it worked.** The list matches what the system owner agreed to.

**Record.** The spreadsheet with its date, who reviewed it, and what changed. The audit log shows who downloaded it and when.

# Let a new network reach the site

::: card
| Procedure | |
|---|---|
| Purpose | Allow a new office or VPN to open Brigalow |
| Who | Azure operator |
| When | A network change is approved |
| Time | 15 minutes, and a short interruption |
:::

**Before you start.** Get the exact public range from your network team, such as `203.0.113.0/28`. Don't use a range that belongs to a mobile or home internet provider, because other people share it.

1. Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.
2. Open `$W/app-command`. Add another `--allow <range>` and leave everything else as it is.
3. Run it:

   ```bash
   source "$W/app-command"
   ```

4. Store the changed folder where your team keeps it, and delete the copy on your computer.

**Check it worked.** Someone on the new network can sign in, someone on an old one still can, and a phone on mobile data can't.

**Record.** The change number and the range.

# Change the signing rules

::: card
| Procedure | |
|---|---|
| Purpose | Change who must approve, how many, or whether timestamps are needed |
| Who | Administrator to create policies, Azure operator to switch to them |
| When | Your security team agrees to a change |
| Time | 30 minutes |
:::

Policies can't be edited, so you create new ones and switch to them.

**Before you start.** Open a working session and sign in to Brigalow from it, with an account that has the **Administrator** role (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

1. Choose new names. Adding the month helps, such as `scripts-auto-2027-02` and `scripts-review-2027-02`.
2. Open **Policies** and create both, even if only one is changing (*Administrator Guide*, guide 3). For the automatic one, choose **Nobody** under **Who approves requests**. **If your site asks for a second person, wait until another administrator has confirmed both.** Uploads can't be signed with a policy that still waits.
3. In `$W/app-command`, set `--policies scripts-auto-2027-02,scripts-review-2027-02`. If it has `--pipelines`, put the new automatic policy's ID in `pipelines.json` too.

   **For another rule just for programs or Office macros,** leave `--policies` as it is, and add `--program-policy programs-review` or `--macro-policy macros-review`, with the name of the policy you made. Programs need `--programs` too, and macros need `--macros`.
4. Run it with `source "$W/app-command"`. Then replace any API tokens (*Administrator Guide*, section 12), because the old ones stop working.
5. Delete `session.txt` and `session.json`, then store the private folder again.

**Check it worked.** Upload a harmless script and a risky one. Open the risky one and check that it needs the right number of approvals. If programs or Office macros have a policy of their own, upload one of those too. **Policies** says what each one is in use for.

**If it goes wrong.** Put the old names back in `--policies` and run it again. The old policies still exist. If you added `--program-policy` or `--macro-policy`, take it out and add `--turn-off program-policy` or `--turn-off macro-policy` for this one run. New files then use the review policy again.

**Record.** The change number, the old and new names, and who agreed.

::: note
Requests that were already waiting keep the rule they started with. That's so for an easier rule and for a stricter one.
:::

# Replace the signing key and certificate

::: card
| Procedure | |
|---|---|
| Purpose | Move to a new key and certificate before the old certificate expires |
| Who | Key custodian, administrator, Azure operator, certificate authority, Windows team |
| When | Start two months before the certificate expires |
| Time | About an hour of work, spread over a few weeks. Nobody has to stop signing |
:::

Both keys are connected during the change. Everything is signed with the old one until you switch, so it doesn't matter how long your certificate authority takes.

::: warning
**If the certificate has already ended,** nothing new can be signed until step 10. The same steps work, so start at step 3 and ask your certificate authority to hurry.

- **Files signed before still run** and can still be downloaded, if they have a timestamp.
- **Files that were waiting for a reviewer are closed** within a few minutes, and whoever sent them is told. They have to be sent again after step 10. Builds that use `Send-ForSigning.ps1` do that by themselves on their next run.
- **New uploads say *The signing certificate has expired*,** and builds fail with that reason. Tell the people who upload files.
:::

::: note
We rehearsed these steps on a test site in Azure, with a throwaway certificate authority. Scripts were uploaded the whole time and none was refused. The new key took over within minutes of step 10. `docs/proof/key-change` has the results. We haven't rehearsed going back to the old key.
:::

**Set up the new key**

1. Open **Keys** and check when the certificate ends. From 60 days before, there's also a number next to **Keys** in the menu, and key custodians and administrators get an email if email is set up.
2. Choose the key and look at **Timestamps**. If any files have none, they stop working on that date, so each has to be signed again first. Choose **See them**, then **Download for Excel**, and keep that list.
3. Open a working session (*Azure Deployment Guide*, section 12). Step 4 restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.
4. Make the new key in the vault and connect it. Put the month in its name:

   ```bash
   deploy --stage new-key --key-name script-signing-2027-02
   source "$W/app-command"
   ```

   **For a team's own key,** add `--for-project` with the project's name from `projects.json`, such as `--for-project payroll`. Do the same in step 12. In step 10, change the names in `projects.json` instead of `--policies`.

   The first command ends with the new key's ID. Give it to your key custodian. **Store the private folder again**, because the ID is now in it.

5. As a key custodian, open **Keys**, add the new key with that ID, and create a certificate request (*Administrator Guide*, guide 4). Use the same name as last time, so App Control rules that go by name keep working.
6. Send the request to your certificate authority.
7. When the certificate comes back, have the Windows team add it to *Trusted Publishers*. **Leave the old one there**, because files signed with it still need it. Wait until it's on every computer. `Get-SigningReadiness.ps1` asks each one and lists those without it (*Administrator Guide*, guide 9). Give it the new certificate's thumbprint, which Windows shows on the certificate's **Details** tab. **A computer that doesn't have it yet refuses every script signed after step 10,** and goes on running the old ones.

   ![Where the certificates go in Group Policy. You should see both, the old one and the new one](../proof/group-policy/gp-trusted-publishers.png)

8. As a key custodian, load the certificate on the key's page. Check who it's issued to and when it ends, then activate the key. If your site asks for a second person, another key custodian does that last part. Nothing uses it yet. Every administrator and key custodian gets an email about it.

**Switch to it**

9. As an administrator, open **Policies** and create two policies with the new key, such as `scripts-auto-2027-02` and `scripts-review-2027-02`. Copy the other settings from the ones you use now, whose **Limits** column says **In use for uploads that pass every check** and **In use for uploads a person has to approve** (or **In use for scripts a person has to approve**). **If any say *In use for programs*, *In use for Office macros* or *In use for Office macros and programs*, make a new one of each of those too.** Otherwise those files go on using the old key, and can't be signed once it ends.

    **If builds use API tokens, make their new ones now,** with the new automatic policy's ID (*Administrator Guide*, guide 12). They get nothing signed until step 10, so keep them ready, and don't put them in place yet. **Users** lists the tokens that work now, with who made each one.
10. If your site asks for a second person, check on **Policies** that all the new ones are confirmed. Put the new names in `--policies` in `$W/app-command`, and in `--program-policy` and `--macro-policy` if it has them. If pipelines use Brigalow, put the new automatic policy's ID in `pipelines.json` too. Then run `source "$W/app-command"`. New uploads now use the new key.
11. **Straight away, put the new API tokens in place.** Until then, whatever those builds send ends as **Couldn't finish**, and says that they're set up for a policy that uploads don't use now. Nothing is lost: `Send-ForSigning.ps1` sends the same files again on its next run. On **Users**, an old token says that nothing it sends gets signed. Turn each one off once nothing uses it. Then upload a harmless script, and check that it's signed with the new certificate.

**A week later**

12. Files that were already waiting for a reviewer still use the old key, and close by themselves if its certificate ends first. Whoever sent them gets an email if email is set up, and the file's page says that there's a working key now and to upload it again. Open its page from **Keys** and look at **Still to sign**. When it says **Nothing**, disconnect the key from the vault:

    ```bash
    deploy --stage finish-key
    source "$W/app-command"
    ```

    Then store the private folder again.

13. Leave the old key **active** on the **Keys** page for as long as people need to download files it signed. It can't sign anything new, because it's no longer connected. Brigalow doesn't warn you about its certificate any more.
14. Sign the files on your list from step 2 again. Upload the originals, because Brigalow doesn't accept a script, program or installer that's already signed.

**Check it worked.** A newly signed script and an old one both show `Valid` on a normal computer. If you sign programs, a new one and an old one both run where App Control is on. **Policies** shows the new ones as **In use for uploads that pass every check** and **In use for uploads a person has to approve** (or **In use for scripts a person has to approve**, **In use for programs**, **In use for Office macros** or **In use for Office macros and programs** if you use separate policies for those).

**If it goes wrong.** Before step 10, nothing has changed for anyone. After it, put the old names back in `--policies` and run the app command. Brigalow signs with the old key again, as long as you haven't done step 12.

**Record.** Both certificates' serial numbers and dates, the key IDs, and who took part.

# Stop a key in an emergency

::: card
| Procedure | |
|---|---|
| Purpose | Stop a signing key being used, when you think someone may be misusing it |
| Who | Key custodian. The security team decides |
| When | Straight away |
| Time | 10 minutes to stop signing. Longer to clean up |
:::

::: danger
Disabling a key is permanent. You'll need a new key and certificate afterwards. If you aren't sure, the security team should decide, but don't wait long. A new certificate costs less than a bad signature.
:::

**Get ready before you ever need this**

- Choose two people who can do step 1. They need the **Key Vault Contributor** role on the vault, which can't sign or read passwords. If you use temporary access, make sure they can turn it on without waiting for someone.
- Choose two key custodians who can do step 2, and leave command-line sign-in on.
- Practise on the test site. Step 1 can be undone there. Step 2 can't.

**Stop signing**

1. **Fastest: cut Brigalow off from the vault.** This works even if someone controls Brigalow's server or has stolen its identity. The vault accepts connections only from Brigalow's network, and Brigalow isn't allowed to reconnect itself.

   ```bash
   az login
   S=<subscription ID>
   G=<resource group>
   V=<vault name>
   C=$(az keyvault show --subscription "$S" -n "$V" \
     --query "properties.privateEndpointConnections[0].id" -o tsv)
   az keyvault private-endpoint-connection reject --subscription "$S" -g "$G" \
     --vault-name "$V" -n "${C##*/}"
   ```

   We rehearsed this on Azure on 23 December 2026. The site couldn't sign from that moment, and the vault refused everything within a minute. The site itself also closed. From version 1.98 it should stay open unless it restarts, so you can do step 2 straight away. We haven't tried that on Azure. Your SIEM still has the audit log.

   **To connect it again,** once your security team agrees, use the same window. If you've closed it, run the commands above again first, all but the last one. If Azure says the connection is `Updating`, wait a minute and run it again:

   ```bash
   az keyvault private-endpoint-connection approve --subscription "$S" -g "$G" \
     --vault-name "$V" -n "${C##*/}"
   ```

   In our rehearsal, the site was back in half a minute, without a restart.

   ::: warning
   **Files that were approved in the meantime are waiting, and Brigalow signs them as soon as the vault answers.** They can also be harmless files that nobody had to approve. If the key isn't fine, do step 3 before you connect it again.
   :::

2. **To keep the site running, disable the key in Brigalow instead.** Do this if you trust the server and the problem is a person or a file. Sign in as a key custodian, open **Keys**, choose the key, then choose **Disable key** and confirm.

   ![Brigalow asks before it disables a key](images/key-disable.png)

   Nothing more can be signed with it through Brigalow, and nobody can download files it signed. **This can't be undone.** If you've just joined the custodians group, sign out of Brigalow and sign in again first.

   **On Azure, the key stays on in the vault.** Brigalow may sign with it there, but isn't allowed to change it. Its page in Brigalow names the key and its version.

   ![The key's page says what's still on in Azure](images/key-still-on.png){.part}

   ::: warning
   **Don't turn it off in the vault yet.** If only one project has keys, Brigalow can't start while it's connected to one that's off, so the next restart or upgrade would take the site down. Make a new key and switch to it first (SOP 8). Its `finish-key` step disconnects the old one. If several projects have keys, the site starts as long as another project's key works, and only this project can't sign. Brigalow goes on asking the vault for the key, though, and `/healthz` counts it under `keys_off`. Then someone who manages the vault opens it in the Azure portal, chooses **Keys**, the key and that version, sets **Enabled** to **No**, and saves. If you can't wait for that, cut the vault off instead, as in step 1. That stops all signing.
   :::

   Each file's page says why, and tells people to ask your security team about copies they already have:

   ![What people see once the key is off](images/key-off.png)

   Files still waiting for a reviewer can't be signed either. Brigalow says how many there are before you confirm. Brigalow then closes them by itself within a few minutes, and tells whoever sent them. **Ask reviewers not to reject them,** because a build would take that as a no to the file. Ask people to upload them again once there's a new key. Builds that use `Send-ForSigning.ps1` send them again by themselves. Until then, **Scripts** and **Folders** ask people to wait.

3. If you did step 1 and the key turns out to be fine, connect the vault again with the `approve` command in step 1. If the key isn't fine, try step 2 while the vault is still cut off, because turning the key off doesn't need the vault. Then reconnect it once the server is safe.

   If the site restarts, it can't open without the vault. In that case, reconnect it once the server is safe and do step 2 in the same minute. Brigalow goes back to each waiting file within ten minutes, so it can sign some of them first. Step 4 finds those.

**Find out what was signed**

If you can still open Brigalow and you trust the server, start with **Keys**, choose the key, then **See the files it signed**. You need to be an administrator, approver or auditor. **Download for Excel** gives you the list. The next two steps don't rely on the server, so do them as well.

4. Get every signature Brigalow asked for. In your SIEM:

   ```kusto
   let names = Brigalow_CL | where Action == "script.uploaded" | project Subject, Script = tostring(Details.name);
   Brigalow_CL
   | where Action in ("request.signed", "request.failed", "request.waiting", "key.csr")
   | join kind=leftouter names on Subject
   | project TimeGenerated, Action, Script, Subject
   | order by TimeGenerated desc
   ```

5. Get every signature the vault made, and compare the number and times:

   ```kusto
   AZKVAuditLogs
   | where OperationName == "KeySign"
   | summarize Signatures = count() by bin(TimeGenerated, 1h), CallerIpAddress
   ```

   A signature in the vault's list with nothing in Brigalow's at that time is the one to worry about. `request.waiting` usually means that Brigalow used the key, but a service didn't answer, so nobody got that signature and the file is signed again later. If its reason is `revocation_unknown`, the key wasn't used. If it was the signing service that didn't answer, there can be more of those than entries.

**Decide about computers**

6. If nothing bad was signed, leave the old certificate trusted. Files that are already signed keep working.
7. If something bad was signed, or you can't tell, stop trusting the certificate. **Everything signed with it stops working,** so tell people first.
   - **Scripts and macros:** remove the certificate from *Trusted Publishers* and add it to *Untrusted Certificates* on every computer. Both are in Group Policy, under Public Key Policies.

     ![The certificate under Untrusted Certificates](../proof/group-policy/gp-untrusted.png)

   - **Programs and installers:** take the rule that trusts the certificate out of your App Control policy. The policy keeps its own list, separate from the one above. Where App Control isn't on, Windows runs them whatever you do to the certificate, so find them and remove them.
   - Ask your certificate authority to revoke it as well.

**Get going again**

8. Follow SOP 8 from step 3 to make a new key and switch to it, then sign the files people need most.

**Check it worked.** Uploading a script no longer gets a signature. If you removed trust, an old signed script is refused on a test computer, and an old signed program is blocked where App Control is on. Windows now says `NotTrusted` about the script:

![Windows 11 refuses a signed script, because its certificate isn't trusted any more](../proof/group-policy/certificate-not-trusted.png)

**Record.** An incident report with the times, who decided, both lists of signatures, and any that didn't match.

# Do the daily check

::: card
| Procedure | |
|---|---|
| Purpose | Notice problems before your staff do |
| Who | Administrator |
| When | Every working day |
| Time | 5 minutes |
:::

1. Open **Overview**. Anything that needs attention is at the top, above **Recent uploads**, with a button or links that take you to it:

   - people waiting for access
   - requests that close in the next day with no decision
   - files that have been checking for over 15 minutes, or couldn't be finished
   - signed files that are now blocked, or need a reviewer
   - certificates that end soon
   - API tokens that stop working within 5 days
   - a list of known malware that's more than a week old
   - the Windows sandbox not working, if you use it
   - your SIEM, email or threat lists not working
   - the website's clock and the database's disagreeing

   ![The Overview page with several things to look at](images/overview-alerts.png)

2. Deal with each one, using the table below. If only **Recent uploads** is there, nothing needs you.
3. Open **Audit log** and choose **Sign-ins and access**. Look for access changes you didn't expect. Changes to groups are in Entra ID's audit log, not here.

| If you see | Do this |
|---|---|
| **A clock is wrong** | Tell the person who runs the server today. On Azure, both clocks are Microsoft's, so raise it with them. On your own servers, check the time service on each. It shows from one minute apart. **If this server is more than 30 seconds slow, builds that need no token are refused,** and the audit log says their identity isn't valid yet. Sign-ins may fail too. From five minutes, no request is closed for its certificate until the clock is right. Then everything carries on by itself. Run the builds that were refused again |
| Requests that close soon | Remind the reviewers. **Approvals** says who can decide |
| Files still checking after 15 minutes | Programs and installers are checked one at a time, so scripts can wait for one or two of them. Scripts being tried on Windows aren't listed until 45 minutes have gone. If nothing moves, see the *Administrator Guide*, "When something goes wrong" |
| **Files waiting for a service that doesn't answer** | Open one to see which. Brigalow keeps trying for 24 hours, and signs them by itself. If it lasts more than an hour, tell the person who runs the server. After 24 hours, files have to be uploaded and approved again |
| Files that couldn't be finished | Ask for them to be uploaded again. If it keeps happening, see the *Administrator Guide*, "When something goes wrong" |
| A file that "no longer matched what was uploaded and approved" | SOP 24, straight away |
| Certificates that end soon | SOP 8 |
| A key is **Off where it's kept** | Ask whoever looks after the vault whether turning it off was a mistake. If it was, have them turn it back on; Brigalow signs waiting files within about ten minutes. If it was on purpose, disable the key in Brigalow too, and replace it with SOP 8. **If no other project has a key, have it turned on again first, and leave it on until step 12 of SOP 8 has disconnected it.** Brigalow can't start again while it's off |
| API tokens that stop working soon | *Administrator Guide*, "Create an API token". Make a new one, put it where the old one was, then turn the old one off |
| An old list of known malware | SOP 12 |
| **Scripts aren't being tried on Windows** | "If it stops working", at the end of SOP 23. Nothing is signed that shouldn't be, but reviewers get more to read |
| **Not getting through** on the SIEM page | SOP 11 |
| A warning on **Email** or **Threat lists** | SOP 16 |
| **Signed files now on a threat list**, or **now blocked** on the Overview | SOP 17, straight away |
| Signed files that **need a reviewer** on the Overview | Ask a reviewer who didn't upload them to read them |
| An access change nobody can explain | Block the person who made it (SOP 3) and tell your security team |
| A blocked file that matched malware | Tell your security team, and check the computer it was uploaded from |

**Record.** Only if you found something.

# Get the SIEM feed working again

::: card
| Procedure | |
|---|---|
| Purpose | Get audit entries flowing to your security team again |
| Who | Administrator and Azure operator |
| When | The SIEM page says **Not getting through** |
| Time | 15 to 60 minutes |
:::

Nothing is lost while it's down. Brigalow remembers the last entry that arrived and carries on from there, trying again at least every five minutes.

1. Open the SIEM page and read **What's wrong** and since when.

   ![A connection that isn't getting through](images/siem-failing.png){.part}

2. Fix the cause:

   | Likely cause | What to do |
   |---|---|
   | The token was refused | Make a new token in the SIEM, replace the token file and restart Brigalow |
   | The address didn't answer | Check the SIEM is running, and that the network allows the connection |
   | The certificate isn't trusted | Check whether the SIEM's certificate was replaced. Update `tls_ca_file` if you use your own authority |
   | Microsoft Sentinel refused it | Check that Brigalow's managed identity still has the **Monitoring Metrics Publisher** role on the `brigalow-audit-log` data collection rule, and that the `brigalow-dce` data collection endpoint still exists |
   | The page has no connection at all | Someone used `--turn-off sentinel`. Put `--sentinel` back in `app-command` and run it |

3. Wait up to five minutes, then refresh the page.
4. Choose **Send a test entry**.

**Check it worked.** The page says **Up to date**. In Microsoft Sentinel, this shows no missing entries:

```kusto
Brigalow_CL
| summarize Entries = dcount(Seq), First = min(Seq), Last = max(Seq)
| extend Missing = Last - First + 1 - Entries
```

**Record.** How long it was down, and why.

# Refresh the malware signatures

::: card
| Procedure | |
|---|---|
| Purpose | Give the sandbox today's list of known malware |
| Who | Azure operator |
| When | Every working day if you can, and at least weekly |
| Time | 10 minutes, and a short interruption |
:::

The sandbox has no network, so it can't update itself. Its malware list is built into its image, and the only way to refresh it is to build a new one. There's no automatic refresh yet. If the list is more than a week old, administrators see a warning on the **Overview**.

1. Open a working session (*Azure Deployment Guide*, section 12), with the same version of the repository your site runs. A newer one would change the rules that read scripts too. Step 3 restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.
2. Build a new sandbox image. Azure builds it from scratch, so it fetches today's list:

   ```bash
   az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
   ```

3. Tell Brigalow to use it:

   ```bash
   source "$W/app-command"
   ```

**If you use the Windows sandbox,** build its image again once a month too, for Windows' own updates. Use step 2 of SOP 23, then step 3 here. It has no malware list of its own.

**Check it worked.** Upload a harmless script. Its page shows the ClamAV version and date under **What the checks found**. Within a day, Brigalow also checks the files it's already signed against the new list. The page of any signed file says when it was last checked again. **Download for Excel** in **Signed files** says it for all of them.

**If it goes wrong.** Brigalow keeps using the old image until the app command finishes, so nothing breaks. Try the build again later.

**Record.** The date.

# Collect the month's audit evidence

::: card
| Procedure | |
|---|---|
| Purpose | Keep a checked copy of the audit log somewhere Brigalow can't reach |
| Who | Auditor or administrator |
| When | On the first working day of each month |
| Time | 15 minutes |
:::

1. Open **Audit log** and choose **Download as evidence**. This saves `brigalow-audit.jsonl`.

   ![The Audit log page](images/audit-log.png){.part}

2. Check it with the `brig` tool, which is inside the Brigalow image. This needs Docker and permission to download from your registry. If you don't have those, ask your Azure operator to do this step, or to give you a copy of `brig`.

   ```bash
   az acr login --name <registry>
   docker run --rm -v "$PWD:/work:ro" <registry>.azurecr.io/brigalow:1 \
     brig audit verify /work/brigalow-audit.jsonl
   ```

3. Check that this is the same log your SIEM has. The tool prints the last entry's number and hash. Look up that number in your SIEM, and compare the hash:

   ```kusto
   Brigalow_CL | where Seq == <number> | project Seq, EntryHash
   ```

   If you run your own HSM instead of Azure Key Vault, use a signed checkpoint from `brigalow-audit checkpoint`.
4. Get the month's list of signed files. Open **Scripts** and choose **Signed files**. Choose **Filter**, set **From** and **To** to the month, and choose **Show**. Then choose **Download for Excel**. Look through **Automatic checks only** for anything you didn't expect, and check that **Needs a reviewer** is empty. For what was rejected, blocked or never decided, choose **Numbers for a period** and set the same dates. *Explain the numbers for a month*, in the *Administrator Guide*, guide 5, says what each one means.
5. Save both files, named with the date, where only auditors can change them. **If somebody else sends you a spreadsheet,** check that it's the one Brigalow made (*Check a spreadsheet somebody gave you*, in the *Administrator Guide*, guide 5).

**Check it worked.** The tool says how many entries it verified, and both hashes are the same. That number is higher than last month's.

**If it goes wrong.** If verification fails or the hashes differ, **treat it as a security incident**. Keep the file, don't change anything, and compare it with last month's copy to find where they first differ.

**Record.** The files, the number of entries, the last hash, how many files were signed, rejected and blocked, and who checked them.

# Upgrade Brigalow

::: card
| Procedure | |
|---|---|
| Purpose | Move to a newer version safely |
| Who | Azure operator |
| When | A new version is available. Test site first, then production |
| Time | 45 minutes, with a few minutes' interruption |
:::

**Before you start**

- Read `docs/changes.md` in the new version. For each version, it says what's new, whether it changes the database, and what you have to do.
- Check that the test site has run the new version for at least a few days.
- Tell people when it will happen. Anyone partway through signing in will have to start again.

**Steps**

1. Note the time, and the version you have now. It's at the bottom of Brigalow's **Help** page, from version 1.83 on. In the folder you installed from, `git describe --tags --always` shows it too. Versions before 1.81 have no tag, so it shows a short code instead. Use that wherever these steps say `v1.82`. If you had to go back, you'd build that version, and restore the database to this moment if the upgrade had changed it.
2. Download the audit log as evidence (SOP 13). Then open **Scripts**, choose **Signed files**, clear the search and choose **Download for Excel**. Keep it as `before.csv`. Once in a while, a version changes which file counts as the newest, or is marked for a reviewer. When you've finished, download the list again as `after.csv`, and see which ones changed in PowerShell:

   ```powershell
   $newer = 'A newer file with this name was signed (UTC)'
   $was = @{}
   Import-Csv .\before.csv | ForEach-Object { $was[$_.Link] = "$([bool] $_.$newer) $($_.Now)" }
   Import-Csv .\after.csv |
     Where-Object { $was.ContainsKey($_.Link) -and $was[$_.Link] -ne "$([bool] $_.$newer) $($_.Now)" } |
     Select-Object File, Now, @{ n = 'Newest'; e = { -not $_.$newer } }, Link | Format-List
   ```

   No answer means that nothing changed. **For each file it lists, look at where it's used.** If it isn't the newest any more, put the newest one there.
3. Get the version you tested. **Clone the repository again, into a new folder,** so that nothing from before is in it. Your private folder stays where it is. In the new folder, this lists the versions, then moves to one:

   ```bash
   git fetch --tags
   git tag --sort=version:refname
   git checkout v1.123
   git rev-parse HEAD   # compare it with the code from whoever supplies Brigalow
   ```

   Get that code by another route, such as a phone call. If it's different, stop: the copy isn't the one that was tested.

   **From version 1.110 on,** also run `python3 -I -B scripts/release_files.py check`. It compares every file with a list of checksums, finds added ones, and ends with a second code to compare in the same call.

4. Open a working session (*Azure Deployment Guide*, section 12). Check that nothing is **Checking**. Files that wait for a reviewer can go on waiting, and so can a folder that somebody is still sending: they choose the same folder again afterwards, and it carries on.
5. Build both images. The malware scanner and the rules that read scripts are in the second one:

   ```bash
   az acr build --subscription "$S" -r "$R" -t brigalow:1 --platform linux/amd64 --target production --build-arg COMMIT=$(git rev-parse HEAD) .
   az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
   ```

   Your security team may want a list of what's in the new images. `docs/assurance/releases.md` in the source has the command.

   **If you use the Windows sandbox,** build that too, before the next step. The site only starts using a new image when `app-command` runs:

   ```bash
   az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:windows --platform windows deploy/sandbox-windows
   ```

6. Update the database, then start the new version:

   ```bash
   deploy --stage migrate && source "$W/app-command"
   ```

   If the update fails, the new version isn't started. The command waits up to 12 minutes for Azure to hand over what went wrong, then shows it. Fix that and run the same line again. If it says the update may still be running, follow what it says first.

   **Always run `app-command`, and don't type the command yourself.** Every run starts from nothing, so an option that's left out would turn that feature off. If one was there last time and isn't now, the command stops, says which, and changes nothing.

**Check it worked.** `/healthz` says `ok`, a harmless script gets signed (after someone approves it, if a person reads every script), a risky one waits for review, and the SIEM page says **Up to date**. If you've turned on Office macros or programs, the **Scripts** page still accepts them.

**For about a day after upgrading from 1.102 or earlier,** folders with files that aren't signed may say that an older version checked some of the others. Brigalow reads signed files again within about a day, and that goes away by itself. A reviewer can have it done sooner (*User Guide*, guide 12). If it's still there after two days, look at when a file was last **Checked again** on its page, and see *When something goes wrong*.

**If the new version doesn't start,** the command says so after five minutes. Azure keeps the old one running, with its old settings. **Don't leave it like that if the upgrade changed the database,** because the old version can't start again once it stops. Look at the messages in Log Analytics, fix the setting and run `app-command` again.

**What going back keeps, and what it doesn't.** Read this before you upgrade, so that nothing surprises you:

| | If no version in between changes the database | If one does |
|---|---|---|
| Files, decisions, folders and the audit log | All kept, including what happened on the new version | Everything since the upgrade is lost from Brigalow. Your SIEM still has the log |
| Files waiting for a reviewer | Still waiting, and can be decided on either version | As they were when you upgraded |
| Files waiting for a service that's away | Going back to 1.92 or earlier, they fail. Their author uploads them again, and somebody approves them again | The same |
| PowerPoint slide shows (`.ppsm`) | 1.119 and earlier don't know this kind. Decide on any that are waiting before you go back. Ones that are signed already still work on computers, but don't count on downloading or checking them again there | The same |
| Messages for a webhook that haven't arrived | Every version from 1.121 on sends them. 1.120 and earlier can't run on this database | The ones since the upgrade are lost. 1.120 and earlier try each message once, so the other system has to look up what it missed |
| A GitHub build that has to come from a protected branch | Earlier versions check that too, with the same file. Keep using the new version's folder for `deploy`: the older tool doesn't know `allow_unprotected_branch`, and would put it in the rule, so that build would be refused | The same |
| A rejection that was taken back as a mistake | Before 1.97, it says **Couldn't finish**. It can still be sent again | Lost |
| Who looks after signed files, how often owners are asked, and what they answered (from 1.121) | Kept | **Lost, and the next upgrade doesn't bring it back.** Before you go back, open **Audit log**, search for `script.owner_changed`, and choose **Download for Excel**. It says who was given which file. Note the number of months on **Retention** too. After the next upgrade, hand the files over again (SOP 29) and set the months. The answers stay only in that download and in your SIEM, so owners are asked again |
| Roles in one project (from 1.122) | Every version from 1.122 on has them. 1.121 and earlier can't run on this database | Going back to 1.122 or later: as they were when you upgraded, so **don't** do SOP 34. Going back to 1.121 or earlier: **lost, and nobody with only such roles can get in.** Do SOP 34 first |
| Directory groups as approvers in a policy (from 1.123) | Every version from 1.123 on has them. 1.122 and earlier can't run on this database | Lost, like every policy made since the upgrade, also one with a key for build records. **Put the names of the policies you used before back into the settings before you start the older version:** `--policies`, and `--program-policy`, `--macro-policy`, `projects.json` and the IDs in `pipelines.json` if you use them. Otherwise nothing can be signed |
| Projects that people can upload to besides the first one (from 1.122 of the Azure tool) | The older server takes them as they are, so nothing has to come out. Keep using the newer version's folder for `deploy`, as in step 1: the older tool doesn't know `--projects`. **Before 1.122 there are no teams,** so every approver, auditor and administrator sees every project's files | The same. A project that was made since the upgrade isn't in the copy of the database, so take it out of `projects.json` too, with `--project-gone` |
| What the newer version added, such as columns and warnings | Gone from the pages. It's all there again when you upgrade the next time | The feature comes back with the next upgrade. What people entered in it doesn't |

**If it runs but isn't right, go back.** If **Overview** says that files are waiting for a service, wait until they're signed if you can. Versions before 1.93 don't know about waiting, so those files would fail there and need another upload and approval.

1. Keep the new version's folder for every `deploy` command, because the older tool may not know which database this site has. Get the version you had before in a second folder, and build both images from there (step 5):

   ```bash
   git worktree add ../brigalow-earlier v1.82 && cd ../brigalow-earlier   # the version you had
   ```

2. **Take out any option that the version you're going back to doesn't have.** It won't start with a setting it doesn't know. There are nine so far. (`--projects` isn't one of them: older servers take several projects.) `--teams` came with 1.122: if you use it and you're going back to an earlier version, do SOP 34. `--macro-policy` and `--program-policy` came with 1.121: if you use them and you're going back to an earlier version, take them out of `app-command`, and add `--turn-off macro-policy,program-policy` for this one run, with only the ones you had. **Look at the number of approvers first.** The older version uses the review policy for every new file, so a program that needed two people may then need one. If that isn't good enough, switch to a review policy with two approvers before you go back (SOP 7), or turn programs off. Files that already wait keep the rule they have. A second `--tsa` came with 1.120: if you have more than one and you're going back to an earlier version, leave only the first in `app-command`, and add `--turn-off second-tsa` for this one run. `--revocation-list` came with 1.116: if you use it and you're going back to 1.115 or earlier, take it out of `app-command`, and add `--turn-off revocation-list` for this one run. `--marking` came with 1.113: if you use it and you're going back to 1.112 or earlier, put `--marking off` in `app-command`. `--second-person` came with 1.112: if you use it and you're going back to 1.111 or earlier, put `--second-person off` in `app-command`. Policies that still wait aren't used by the older version. **`--lock-after` came with 1.109, and a site installed with 1.109 or later has it even if you never typed it:** if you're going back to 1.108 or earlier, put `--lock-after off` in `app-command`. `--gb-a-day` came with 1.88. If you use it and you're going back to 1.87 or earlier, take it out of `app-command`, and add `--turn-off gb-a-day` for this one run.
3. Look at the column *Changes the database?* in `docs/changes.md`, for every version after the one you're going back to.
   - **If they all say No,** go back to the first folder and run `source "$W/app-command"`. That's all.
   - **If you made a policy with SHA-384 or SHA-512** and you're going back to 1.114 or earlier, treat it as a Yes, even if nobody has used that policy. Those versions can't read it, and pages such as **Policies** would stop working.
   - **If one says Yes,** the old version can't start on this database, so don't try. Go back to a copy of the database from before the upgrade. Restore it to the time you noted before you upgraded and move to it, as in SOP 15. Before 1.83, Brigalow can't mark the move in its own audit log, so write it in your change record. **Anything uploaded, decided or signed since then is lost from Brigalow,** so download the audit log first.

::: good
We did both on Azure on 29 December 2026. The upgrade took 3 minutes, and the site answered every check while it ran. Going back to the earlier version, on another copy of the database, took 6. On 1 January 2027 we upgraded from 1.105 to 1.114, which changes the database, in 4 minutes. The site answered all the time, and nothing was lost.
:::

**Record.** The change number, both versions, and the result of each check.

# Practise restoring the database

::: card
| Procedure | |
|---|---|
| Purpose | Prove the backups work, and know how long a restore takes |
| Who | Azure operator |
| When | Every six months, and before going live |
| Time | About 20 minutes |
:::

This makes a temporary copy and leaves the real database alone. The copy costs money while it exists, so finish on the same day.

1. Open a working session (*Azure Deployment Guide*, section 12).
2. Restore the latest backup to a new server. The first line finds the database this site uses now. To choose a time, add `--restore-time`, such as `2027-02-01T09:00:00Z`.

   ```bash
   PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
   az postgres flexible-server restore --subscription "$S" -g "$G" \
     -n "$PG-drill" --source-server "$PG" --yes
   ```

3. Check what's inside. The database can only be reached from inside its network, so this runs a small job there. It uses Brigalow's limited login and changes nothing.

   ```bash
   deploy --stage check-restore --server "$PG-drill"
   ```

4. Wait ten minutes, then read the answer in Log Analytics:

   ```kusto
   ContainerAppConsoleLogs
   | where JobName == "db-check"
   | project TimeGenerated, Log
   ```

   If the job fails, check whether you've replaced the passwords (SOP 18) since the time you restored to. The copy still has the old one.

5. Delete the copy. **Check that the name ends in `-drill` before you press Enter.**

   ```bash
   az postgres flexible-server delete --subscription "$S" -g "$G" -n "$PG-drill"
   ```

**Check it worked.** The last entry number matches the audit log at the time you restored to.

**Record.** How long the restore took, the entry number, and anything that didn't go to plan.

::: good
We did this on Azure on 23 December 2026. The copy was ready in 8 minutes with every audit entry. A larger database takes longer.
:::

## Move Brigalow to a restored copy

This is for a real disaster, such as a damaged database. If someone deleted the server itself, Azure can bring it back for five days. Do that first, with [Microsoft's steps](https://learn.microsoft.com/azure/postgresql/backup-restore/how-to-restore-deleted-server). We haven't tried it.

 Everything since the time you restore to is lost from Brigalow: uploads, decisions and audit entries. Signed files that people already have keep working.

1. Tell people to stop using the site.
2. Restore a copy (step 2 above). For damage, choose a time just before it with `--restore-time`. Use a name you're happy to keep, because this becomes the real one.
3. Check what's inside (steps 3 and 4). Compare the last entry number with your SIEM, which still has the entries that are missing.
4. **List what security changes would be undone.** The copy is from an earlier time, so it doesn't know about anything done in Brigalow since then. In your SIEM, look for these, and have someone ready to do them again as soon as the site is back:
   - people who were blocked, and roles that were taken away
   - signing keys and API tokens that were turned off
   - signed files that were stopped, and requests that were rejected or withdrawn
   - new signing policies

   If someone was blocked because of an attack, take away their access in Entra ID before you go on.
5. Move the site to it:

   ```bash
   deploy --stage use-restored --server <name of the copy> && source "$W/app-command"
   ```

   This gives the database's owner a new password, sets the website's login, brings the copy up to date with the version you run, and then starts Brigalow on it. If it stops part way, the site stays on its old database. Run the same line again.
6. Do the security changes from step 4 again.
7. **If you'd chosen a second copy of the database, or more storage, give this one its own.** A restore never brings the second copy, and the Azure template doesn't know this database. Step 5 shows the commands for what's missing. Changing the tier stops the site for a few minutes, so choose a quiet time. For a second copy, they're:

   ```bash
   PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["database_server"])' "$W/state.json"); echo "$PG"
   az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --tier GeneralPurpose --sku-name Standard_D2ds_v5
   az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --zonal-resiliency Enabled
   ```

   The last line needs version 2.87.0 or later of the Azure CLI. We haven't tried this step in Azure.
8. Store the private folder again. It now says which database this site has, and later upgrades need that.
9. **If you use a webhook,** messages that were waiting at the time you restored to, and are less than a day old, are sent again. They have the same `event_id`, so a system that looks for repeats ignores them. Messages from after that time are gone from Brigalow.
10. Sign a test file. Look on the **Scripts** page for anything people sent since the time you restored to, and ask them to send it again.

**Tell your auditors.** The log goes on from the last entry in the copy, so your SIEM now has two entries for some numbers: one from before the restore, and one from after. An entry called `database.moved` marks where the second lot starts, and says which was the last entry in the copy. In the SIEM, `TimeGenerated` tells them apart. The first ones are now the only record of what was lost, so keep them.

The old server isn't touched, so keep it until you're sure. To go back to it, run step 5 with its name. If you delete it, running `deploy --stage azure` one day makes it again, empty and in the small size. The site doesn't use that one, so you can delete it again. If the old server has a second copy, you pay for that too. `deploy --stage azure` shows the command that removes only the copy.

::: good
We did this on Azure on 29 December 2026. The copy was ready in 7 minutes, and moving to it took another 5 and a half. A file that was stopped before the backup was still stopped, and a new one was signed.
:::

## If the whole environment is gone

This is for when the resource group was deleted, or its Azure region is away for a long time. We've tried the parts we could on our own computer, not on Azure.

**What goes on working:** every file that's already signed, on every computer that trusts the certificate, as long as it has a timestamp. Nobody needs Brigalow to run them.

**What you'd have left**

| Where | What |
|---|---|
| Your SIEM | The audit log: who sent, approved and rejected what, and why |
| Your own repositories and file shares | The originals and the signed copies |
| The private folder, if you keep a copy outside Azure | The settings of this site |
| The database's backups | **Nothing, unless you chose otherwise.** They're in the same region as the server, for 7 days, and go when the server does. If only the server was deleted, see the start of *Move Brigalow to a restored copy* |
| The signing key | It stays in its vault. A deleted vault can be recovered for 90 days. If a region fails, Microsoft may move the vault to the paired region, which can take hours |

**Get signing again**

1. Install Brigalow again with the *Azure Deployment Guide*, in a resource group with a new name. It starts empty, with a key of its own.
2. Have your certificate authority sign a certificate for the new key, and get it onto every computer **beside the old one** (SOP 8, steps 5 to 11).
3. Give people their roles again (SOP 1), and set up the builds, email, SIEM and threat lists.
4. Send only what has to change. Files that are already signed don't have to be signed again.
5. Keep the old audit log from your SIEM. The new site's log starts at 1.

If you do have a copy of the database, a new site can use it with the new key. In our test, everything was there and the old signed files could still be downloaded. Until there was a new key and new policies (SOP 8), every new file and every approved one failed, with *The signing service didn't respond*.

::: warning
**Decide before you install whether you need a copy in another region.** Azure can keep the backups in the paired region as well, but [only if that's chosen when the database server is created](https://learn.microsoft.com/azure/postgresql/backup-restore/concepts-backup-restore). Our template doesn't choose it: `geoRedundantBackup` in `deploy/azure/main.bicep` is `Disabled`. We haven't tried it with `Enabled`. Ask your records team too, because it puts uploaded files in a second region.
:::

# Get email or a threat list working again

::: card
| Procedure | |
|---|---|
| Purpose | Restore Brigalow's emails or a threat list |
| Who | Administrator, with the Azure operator or Exchange administrator |
| When | The **Email** page says **Not getting through**, or **Threat lists** says **Can't update** |
| Time | 15 to 60 minutes |
:::

Brigalow keeps trying while either is down. When email is back, it sends the ones that still matter, but it gives up on each one after about a week. Files are compared with the last copy of the list, and each file's page says so.

1. Open the page and read **What's wrong** and since when.

   ![The Email page when something's wrong](images/email-failing.png){.part}

2. Fix the cause:

   | It says | What to do |
   |---|---|
   | Brigalow isn't allowed to send from this mailbox | Ask an Exchange administrator to run `Test-ServicePrincipalAuthorization` for Brigalow and the mailbox. A new permission can take two hours |
   | Microsoft 365 has no mailbox at that address | Check whether it was renamed or deleted |
   | The organisation that owns the mailbox hasn't approved Brigalow's email app | Ask that organisation's administrator whether it was deleted from **Enterprise applications**. If so, they need to approve it again and repeat the Exchange steps |
   | Azure didn't give Brigalow a sign-in token | Open a working session (*Azure Deployment Guide*, section 12) and run the app command again |
   | It didn't accept Brigalow's username or password | Get a new password from the feed's owner. In a working session, run `deploy --stage feed-password --feed "<feed name>"` and type it in |
   | The feed's password isn't in Key Vault, or Key Vault doesn't let Brigalow read it | Run the same command. It stores the password and gives Brigalow permission again |
   | There's no collection at that address | Ask the feed's owner whether it moved |
   | Brigalow couldn't connect | Check that your firewall allows the address on the page |

3. For email, choose **Send me a test email**. For a threat list, wait five minutes and refresh the page.

**Check it worked.** The **Email** page says **Working**, and the red box on **Threat lists** is gone. If email was down for more than a day, look at **Approvals**, **Users**, **Threat lists** and **Retention** for anything people weren't told about in time. Check the **Audit log** for holds that were ended, too.

**Record.** How long it was down, and why.

# Deal with a threat list match or a blocked file

::: card
| Procedure | |
|---|---|
| Purpose | Act on a file that's on a threat list, that mentions something attackers use, or that was blocked after it was signed |
| Who | Security team, with an administrator |
| When | Straight away for a signed file. The same day for a blocked one |
| Time | Depends on what you find |
:::

**If the file is already signed**

Brigalow has stopped anyone downloading it, but copies on computers still run.

1. Open **Scripts**, choose **Signed files**, then **Now blocked**. Choose the file. Its page says what was found and when. If a reviewer stopped it, it says who and why.

   ![A signed script that's now on a threat list](images/listed.png){.part}

2. Treat it as real until you know otherwise. Follow SOP 4 from step 2 to find and stop the copies.
3. Talk to whoever uploaded it. Did they write that part? Where did it come from? For a program or installer, the page shows what they said when they uploaded it.
4. Look at the other files they uploaded. In **Scripts**, search for their name. To see everything else they did, search for it in **Audit log** too.

**If the file was blocked before it was signed**

1. Open its page and read **What the checks found**. It names the list and what matched.

   ![What matched, and on which list](images/indicators-found.png){.part}

2. Ask whoever uploaded it why the address is there. If they don't know, treat their computer as suspect.
3. If it's a program someone else made, make sure nobody runs it, and ask the maker about it.

**If the list has taken the entry out again**

Administrators get an email about it. New files with that address are signed as usual. The signed ones it blocked stay blocked until you decide.

1. Ask whoever runs the list, or your security team, why it went. **It can be because it was wrong, or because an attacker has stopped using the address.** In the second case, leave the files blocked, and stop them yourself with SOP 4.
2. If it was wrong, open **Threat lists** as an administrator. Find the box with that entry, and choose **Let people use them again**.
3. Say how you know, then confirm. One word isn't enough. The audit log keeps it as `threat.cleared`, with one entry for each file.

   ![An entry that a list has taken out](images/taken-out.png){.part}

This covers every file that only this entry blocked. One that somebody stopped, or that's on a list for something else, stays blocked. Everyone who had an email that asked them to wait gets another, which says that they can use the file. If the list names the address again, the files are blocked again.

**If the list is wrong and still has the entry**

Do this only when your security team agrees that the address is safe. **It lasts until somebody takes it out of `ignore`,** so Brigalow won't notice if an attacker uses that address later.

1. Open a working session (*Azure Deployment Guide*, section 12). Check that nothing is **Checking**.
2. In `$W/threat-feeds.json`, add the domain or address to that feed's `ignore` list, such as `"ignore": ["github.com"]`. This covers every name under it too. A signed file that matches something else on a list stays blocked, and administrators get an email about that.
3. Run `source "$W/app-command"`, then store the private folder again.
4. Tell the feed's owner, so they can correct it.
5. Once the list has corrected it, take the address out of `ignore` again and run the command once more. Then follow the steps above, or the files are blocked again.

**If the malware match is wrong**

Scanners sometimes match harmless files. Do this only when your security team agrees.

1. Report it to ClamAV, at `https://www.clamav.net/reports/fp`. Don't send a file that has anything private in it.
2. Once they've corrected it, rebuild the sandbox image with SOP 12. Brigalow checks the file again within a day, and clears it if nothing is found.

**Check it worked.** The signed file can be downloaded again, or the blocked one isn't blocked when it's uploaded again.

**Record.** The file, the list and what it matched, what you decided and who agreed. Review the `ignore` list every three months with SOP 5.

# Replace the passwords

::: card
| Procedure | |
|---|---|
| Purpose | Replace the passwords Brigalow uses, all of which are in Key Vault |
| Who | Azure operator |
| When | Every year, and straight away if you think one has been seen |
| Time | 30 minutes. The site can't be used for about five of them |
:::

Nobody has to choose, type or see these passwords. The tool makes new ones and puts them straight into Key Vault. The signing key isn't a password, so use SOP 8 for that.

**Before you start.** Tell people when it will happen. Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

1. Replace the database owner's password. This also puts the template's other settings back, so repeat any changes you made in section 11 of the *Azure Deployment Guide*:

   ```bash
   deploy --stage azure
   ```

2. Replace the website's database password and the one that fetches the sandbox image. **This does both in one go,** because the site can't work properly between them. If the first fails, run it again:

   ```bash
   deploy --stage passwords && source "$W/app-command"
   ```

3. For each threat feed with a password, get a new one from its owner. Then run this and type it in:

   ```bash
   deploy --stage feed-password --feed "<feed name>"
   ```

**Check it worked.** `/healthz` says `ok`, a harmless script gets signed (after someone approves it, if a person reads every script), and **Threat lists** shows a new time under **Last updated**.

**If it goes wrong.** Run the step again. Each one makes a new password and sets it in both places.

**Record.** The date, which passwords you replaced, and why.

::: note
Old versions stay in the vault's history, but they no longer open anything. The vault's log shows every time a password is read. Addresses that start with `10.60.` are Brigalow's own network, and anything else needs explaining:

```kusto
AZKVAuditLogs
| where OperationName == "SecretGet"
| project TimeGenerated, RequestUri, CallerIpAddress,
    ClientId = tostring(Identity.claim.appid), ResultSignature
```
:::

# Turn on Office macros

::: card
| Procedure | |
|---|---|
| Purpose | Let people get the macros in Word, Excel and PowerPoint files signed |
| Who | Azure operator, administrator and Windows team |
| When | Your security team agrees. Test site first, then production |
| Time | 1 hour, and a short interruption |
:::

::: warning
**We've tested this with Office 2024, and partly with Microsoft 365 Apps.** There, Excel files worked, but we couldn't finish Word and PowerPoint. The test in steps 5 to 7 tells you it works with your version and your settings. Don't skip it, and don't go on to production if it fails.
:::

**Before you start.** Set up a test Windows computer. It needs your usual version of Office, the test site's certificates (*Administrator Guide*, guide 9, step 1) and the Office policies in guide 10. Read guide 8 in the *User Guide* with the people who'll review macros.

**If your site was installed or last upgraded before 24 December 2026,** upgrade it first with SOP 14. Older versions don't know about macros and won't start with this option. The upgrade rebuilds the sandbox image too, so you can skip step 2.

**Turn it on**

1. Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.
2. Build a new sandbox image. An old one doesn't know about Office files, so none of them would finish:

   ```bash
   az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
   ```

3. In `$W/app-command`, add `--macros` to the end of the command and leave everything else as it is. Then run it:

   ```bash
   source "$W/app-command"
   ```

4. Open **Users**. For each submitter who shouldn't upload Office files, untick **Office files with macros** and choose **Save access**. Anyone who could already upload every type can upload these too, so do this straight away.

   ![Choosing what someone can upload](images/user-types.png){.part}

**Test it**

5. On the test computer, make a workbook with this macro and save it as `.xlsm`. In Excel, press **Alt+F11**, choose **Insert**, then **Module**, and paste:

   ```vb
   Sub Auto_Open()
       MsgBox "This macro ran"
   End Sub
   ```

6. Upload it to Brigalow, have a second person approve it, and download the signed copy. Right-click the copy, choose **Properties**, tick **Unblock** and choose **OK**. Otherwise Office opens it in Protected View first.
7. Do each of these, in order:

   | Do this | You should see |
   |---|---|
   | Open your original | The macro doesn't run |
   | Open the signed copy | "This macro ran", with no question about trusting it |
   | Type in a cell of the signed copy, save, close and open it again | "This macro ran" |
   | Change the macro's message in the signed copy, save, close and open it again | The macro doesn't run |

   ![A signed workbook's macro runs. The message in our test was different from yours](../proof/office-macros/excel-signed.png){.part}

   Repeat this with:

   - a Word file, with the macro named `AutoOpen`. Type in the document instead of a cell
   - a PowerPoint file, with the macro named `Test`. It won't run by itself, so press **Alt+F8** and run it each time
   - one of your own files, with a form if you use them

   If people use add-ins, also install an unsigned one and restart the program. The add-in shouldn't load.

**If any result is different,** stop, turn macros off as described below, and tell whoever supports Brigalow for you, without including anything sensitive.

**Move to production**

8. Repeat steps 1 to 4 on the production site.
9. Have the Windows team set the Office policies for a few people first. Move on when nothing they need has stopped working.
10. Tell people to unblock each signed copy before they share it, the way you did in step 6.

**Check it worked.** The **Scripts** page accepts Office files with macros, and a signed macro runs on a pilot computer that refuses unsigned ones.

**Keep `--macros` in `app-command` from now on.** A later run without it stops and tells you.

**If it goes wrong.** In `$W/app-command`, replace `--macros` with `--turn-off macros` and run it. If it has `--macro-policy`, take that out too and write `--turn-off macros,macro-policy`. Then take `--turn-off macros` out too, so it isn't there next time. Nobody can upload new Office files. Ones already waiting can still be approved, so reject those in **Approvals**. People can still download the ones already signed. If Office is stopping work people need, undo the policy for them while you find out why.

**Record.** The change number, the version of Office you tested, the result of each test, and who can upload and review macros.

# Turn on programs and installers

::: card
| Procedure | |
|---|---|
| Purpose | Let people get programs (`.exe`), libraries (`.dll` and `.ocx`) and installers (`.msi`) signed |
| Who | Azure operator, administrator, a reviewer and the Windows team |
| When | Your security team agrees. Test site first, then production |
| Time | 1 hour, and a short interruption. Rolling out App Control takes longer |
:::

::: warning
**Signing programs doesn't stop unsigned ones.** Only App Control does that. We've tested it on Windows Server 2025 and Windows 11, but your policy will be different, so don't skip steps 5 to 8.
:::

**Before you start**

- Set up a test Windows computer with the test site's certificates and App Control enforced (*Administrator Guide*, guide 9). The policy has to trust your signing certificate.
- Choose reviewers who can check where software came from. They need a spare computer that isn't connected to anything important. Read guide 10 in the *User Guide* with them.
- Find a small program and a small installer that your own team made and nobody has signed.
- Check that the database has room. Our template gives it 32 GB, and each program can take up 50 MB. SOP 21 deletes old files.

**If you haven't upgraded since programs were added on 24 December 2026,** do that first with SOP 14. Older versions won't start with this option, and the database needs a change. The upgrade rebuilds the sandbox image too, so you can skip step 2.

**Turn it on**

1. Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.
2. Build a new sandbox image. An old one doesn't know about programs, so none of them would finish:

   ```bash
   az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
   ```

3. In `$W/app-command`, add `--programs` to the end of the command and leave everything else as it is, including `--macros` if it's there. Then run it:

   ```bash
   source "$W/app-command"
   ```

4. Open **Users**. For each submitter who shouldn't upload programs, untick **Programs and installers** and choose **Save access**. Anyone who could already upload every type can upload these too, so do this straight away.

   ![Choosing what someone can upload](images/user-types.png){.part}

**Test it**

5. Upload your program and your installer. Fill in **Where did it come from?** first, because Brigalow won't accept them without it.

   ![The upload form, with the question about where the file came from](images/program-upload.png){.part}

6. Have a reviewer open each one, check what it says, choose **download it to test**, try it on the spare computer, and approve it.
7. Download both signed copies. Right-click each one, choose **Properties**, tick **Unblock** and choose **OK**.
8. On the test computer, do each of these:

   | Do this | You should see |
   |---|---|
   | Run your original program | Windows blocks it |
   | Run the signed copy | It runs, without asking |
   | Right-click the signed copy, choose **Properties**, then **Digital Signatures** | Your organisation's name |
   | Run your original installer as an administrator | Windows refuses, and says the system administrator has set policies to prevent it |
   | Run the signed installer as an administrator | Windows shows your organisation's name and the file's name, then installs it |

   ![App Control stops the original program](../proof/windows-lab/app-control-stops-unsigned.png){.part}

   ![Windows refuses the original installer](../proof/windows-lab/installer-refused.png){.part}

   ![Windows names your organisation and the signed installer](../proof/windows-lab/installer-prompt.png){.part}

   If the signed installer works but the program it installed is blocked, that program wasn't signed. Get it signed, build the installer again with the signed copy, then get the new installer signed.

**If any result is different,** stop and check the App Control policy and the certificates. If they're right, turn programs off as described below, and tell whoever supports Brigalow for you, without including anything sensitive.

**Move to production**

9. Repeat steps 1 to 4 on the production site.
10. Have the Windows team turn on App Control for a few people first, in audit mode and then enforced. Move on when nothing they need has stopped working.

**Each time someone shares a signed program or installer**

11. Use the signed copy from its page in Brigalow, not the original. Check your organisation's name under **Digital Signatures**.
12. Unblock it, as in step 7. Otherwise Windows 11 can stop it with **Windows protected your PC**, even though it's signed.
13. Put it in a shared folder that only a few people can change, on a server Windows treats as part of your network (*Administrator Guide*, guide 9).

**Check it worked.** The **Scripts** page asks **Where did it come from?**, and a pilot computer runs a signed program and blocks an unsigned one.

**Keep `--programs` in `app-command` from now on.** A later run without it stops and tells you.

**If it goes wrong.** In `$W/app-command`, replace `--programs` with `--turn-off programs` and run it. If it has `--program-policy`, take that out too and write `--turn-off programs,program-policy`. Then take `--turn-off programs` out too, so it isn't there next time. Nobody can upload new programs. Ones already waiting can still be approved, so reject those in **Approvals**. People can still download the ones already signed. If App Control is stopping work people need, put it back in audit mode for them while you find out why.

**Record.** The change number, the version of Windows you tested, the result of each test, and who can upload and review programs.

# Choose how long to keep files

::: card
| Procedure | |
|---|---|
| Purpose | Delete uploaded files once they're older than your organisation needs |
| Who | Administrator, with the records team's agreement |
| When | Once, after you start using Brigalow, and when your records policy changes |
| Time | 15 minutes, then a 24-hour wait |
:::

::: danger
**Deleted files can't be got back,** except by restoring a backup of the whole database. Get the records team's agreement in writing first.
:::

**Before you start**

- Ask your records team how long to keep files you've signed, and files that were blocked or rejected. Some may have to be kept by law.
- Check whether anyone needs old files for an investigation. Put those files on hold first (*Administrator Guide*, guide 13).
- Tell the people who upload files. After the period, they can't download the signed copy again.

**Steps**

1. Open **Retention**. Note how many files are stored, and how big they are.
2. Open **Change how long files are kept**. Fill in **Days to keep signed files** and **Days to keep files that weren't signed**. The shortest is 7. Leave a box empty to keep those files for good.
3. Choose **Save**.
4. Read the yellow box. It says when deleting starts and at least how many files will go. If the number surprises you, empty both boxes and save. That stops it straight away.

   ![Deleting starts a day after you save](images/retention.png){.part}

5. The next day, open **Retention** again. **Files stored now** shows fewer files.

**Check it worked.** The page shows how long each kind of file is kept. In **Audit log**, there's an entry for your change and one for each file that was deleted.

**If you get an email about a change you didn't expect,** open **Retention**, empty both boxes and save. Then find out who made the change in **Audit log**, and follow SOP 3 if their account may have been taken over.

**If it goes wrong.** If files you needed have gone, stop it as in step 4. Ask whoever uploaded them for the originals. If that isn't possible, restore a backup to a separate server with SOP 15 and copy them from there. Backups last 7 days with our Azure template.

**Record.** The records team's agreement, the periods, who set them and when.

# Choose what's signed without a person

::: card
| Procedure | |
|---|---|
| Purpose | Have a person read every script, or let more harmless ones through |
| Who | Azure operator, with the security team's agreement |
| When | Before you go live, and whenever your security team changes its mind |
| Time | 20 minutes, with a short restart |
:::

**Before you start**

- Read the three settings in the *Administrator Guide*, section 3. Get the security team's choice in writing.
- For `nothing`, make sure you have enough approvers. Every script will wait for one.
- For `reports`, rebuild the sandbox image first (SOP 12) if yours is from before 26 December 2026.

**Steps**

1. Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves.
2. In `$W/app-command`, add `--without-review nothing` to the end, or `plain` or `reports`. If it's there already, change it. Leave everything else as it is. Then run it:

   ```bash
   source "$W/app-command"
   ```

3. Read the last line it prints. It says what's now signed with no person reading it.

**Check it worked.** Upload a script with one line, `Get-Date`:

| Setting | You should see |
|---|---|
| `nothing` | **Needs review**, and "Your organisation has a person read every script" |
| `plain` or `reports` | **Signed** |

For `reports`, also upload one with the line `Get-Service`. It should be signed, with a note that the sandbox couldn't try that command.

**It only affects new uploads.** Scripts that are already signed stay signed. If nobody read one, its page says **Not needed** under **Reviewed**.

**If it goes wrong.** Change the setting back in `$W/app-command` and run it again. Leaving it out doesn't change anything, because Brigalow keeps the last choice.

**Record.** The setting, who agreed to it, and when.

# Turn on the Windows sandbox

::: card
| Procedure | |
|---|---|
| Purpose | Try scripts on Windows as well, so fewer need a reviewer and reviewers see more |
| Who | Azure operator, with the security team's agreement |
| When | Your reviewers mostly see scripts that only read Windows details, or want to see what a script does on Windows |
| Time | 30 minutes, with a short restart |
:::

**Before you start**

- Read `docs/decisions/0016-windows-sandbox.md`. **If you use `plain`, this lets Brigalow sign some scripts that a person reads now.** Get the security team's choice in writing. With `nothing`, a person still reads every script, and just sees more.
- Upgrade first if your site is from before 28 December 2026 (SOP 14).

**Steps**

1. Open a working session (*Azure Deployment Guide*, section 12). Step 3 restarts Brigalow. Files being checked start again by themselves.
2. Build the image. It takes about five minutes, and goes in the same place as the other sandbox with its own label:

   ```bash
   az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:windows --platform windows deploy/sandbox-windows
   ```

   Building it isn't enough. The site goes on using the image it has until you do step 3, even when you've turned this on before.

3. In `$W/app-command`, add `--windows-sandbox` to the end and leave everything else as it is. Then run it:

   ```bash
   source "$W/app-command"
   ```

**Check it worked.** Upload a script with one line, `Get-Service -Name EventLog`. It says **Checking** for longer than usual. That's often six minutes, and can be 15. Then its page has **What it ran on Windows**, with that command in it. With `plain`, it's **Signed**.

**If a script doesn't show what it ran on Windows,** Azure may have had no room for a Windows container, or six scripts were already ahead of it. A person decides, as before. Look for `couldn't be tried on Windows` in Log Analytics.

**If it stops working,** the **Overview** tells administrators after three scripts in a row. In Log Analytics, find why:

```kusto
ContainerAppConsoleLogs
| where Log has "couldn't be tried on Windows"
| project TimeGenerated, Log
| order by TimeGenerated desc
```

| It says | What to do |
|---|---|
| `sandbox_start` or `sandbox_start_timeout` | Azure had no room, or was slow. Wait an hour. If it goes on, ask Microsoft about Windows containers in your region |
| `sandbox_refused` | Something changed, such as a policy, a quota or the image. Look at the sandbox resource group, then build the image again with step 2 and run step 3 |
| `sandbox_unreachable`, `sandbox_unavailable` or `sandbox_address` | Brigalow couldn't reach the container. Check that nobody has changed the sandbox network or its rules |
| `sandbox_identity` | Azure didn't give Brigalow a sign-in token. Run step 3 |
| Anything else | The image doesn't match this version of Brigalow. Build it again with step 2 and run step 3 |

**If it goes wrong.** In `$W/app-command`, replace `--windows-sandbox` with `--turn-off windows-sandbox` and run it. Then take `--turn-off windows-sandbox` out too, so it isn't there next time. Scripts that are already signed stay signed. The next daily check goes by what was tried before each one was signed.

**Record.** Who agreed to it, and when.

# Look into a request that was changed

::: card
| Procedure | |
|---|---|
| Purpose | Find out why Brigalow refused to sign something because its records didn't match |
| Who | Administrator, with the security team and the Azure operator |
| When | A file's page says "What was waiting to be signed no longer matched what was uploaded and approved". A build pipeline gets the code `record_changed` |
| Time | An hour |
:::

Just before it signs, Brigalow compares the request with the policy, the key, the recorded decisions and the uploaded file. This message means one of them was different. **Nothing was signed.** Nobody can cause this from Brigalow's pages, so treat it as someone changing the database until you know otherwise.

1. Tell your security team. Don't change or delete anything yet.
2. Open the file's page. Write down its name, uploader and time, and the ID at the end of the address.
3. Ask the uploader and the reviewers what they did, and when. Compare that with the page.
4. Find every entry about it in your SIEM. That copy can't be changed from Brigalow's database:

   ```kusto
   Brigalow_CL
   | where Subject == "<ID>"
   | project Seq, TimeGenerated, ActorName, Action, Details
   | order by Seq asc
   ```

   An approval that's on the page but not here, or that the reviewer didn't make, was added by someone else.
5. Download the audit log, verify it and compare it with your SIEM (SOP 13, steps 1 to 3).
6. Find out who could have reached the database. Look in Azure's activity log for changes to the database, the vault and Brigalow's container app. The search at the end of SOP 18 shows every time a password was read.
7. If you can't explain it, or anything in steps 3 to 6 doesn't match:
   - Stop signing by cutting Brigalow off from the vault (SOP 9, step 1). That step also says how to connect it again.
   - The site is down now, so use the search in SOP 9, step 4, to list everything signed since the last time you know the records were right. It includes files from build pipelines. Deal with any you can't explain with SOP 4.
   - Connect the vault again when your security team agrees, then replace the passwords straight away with SOP 18. Brigalow needs the vault to do that.

**Check it worked.** You know what changed the request, and nobody can do it again. Then ask the uploader to send the file again. It gets its own checks and its own decision.

**If it goes wrong.** If it happens again, or to several files at once, stop signing first and look into it afterwards.

**Record.** The file, its ID, what was different, who changed it and how, and what you did.

# Hand over or hold one person's records

::: card
| Procedure | |
|---|---|
| Purpose | Give a records officer, an investigator or a court everything about one person's requests and approvals, and nothing about anyone else that isn't needed |
| Who | Auditor. An administrator for steps 1 and 2, because only they can put a file on hold |
| When | When a records request or a complaint arrives. **Do step 1 the same day** |
| Time | 30 minutes |
:::

Do this before you change how long files are kept, and before the person's files get old enough to be deleted. The records stay for good, but the files don't.

**Steps**

1. **Put the files that matter on hold.** Open **Scripts**, choose **All**, and search for the ticket number, the file's name or the person. Open each upload, choose **Put on hold** and give the case number. Every version is an upload of its own.
2. Open **Retention**. Check that **Files on hold** lists all of them.
3. Open **Audit log** and search for the person's name. An old name works here too, but not in steps 1 and 4, so use the one on their page in **Users** there. Choose **Download for Excel**. It has what they did, what other people did with the files they sent, and every reason that was given.

   ::: warning
   **Two people can have the same name,** and the search finds part of a name too. Check the **Login or ID** column. Searching for the person's sign-in name is safer.
   :::
4. Open **Signed files**, search for the same name and choose **Download for Excel**. It has everything signed that they uploaded or approved.
5. For the files themselves, open each one and choose **Download the original**. Note its SHA-256.
6. If someone may challenge the records, choose **Download as evidence** in the audit log as well (SOP 13). It's the whole log, with everyone in it, so give it only to whoever has to check it.
7. Read what you're about to hand over. Entries can name other people, such as reviewers.

**To show what was deleted, and why,** search the audit log for `script.deleted`. Each entry names the file, when it was deleted and how many days files were being kept. Search for `retention.changed` to see who chose that period. The deleted file's page still has its record.

**Check it worked.** Every upload you expected is in the spreadsheet or on hold. After the next deletion, the files on hold can still be opened.

**If it goes wrong.** If a file was deleted before you put it on hold, its record is still there. The file itself may be in a database backup for 7 days with our template (SOP 15), or with whoever uploaded it.

**Record.** Who asked, what you gave them, when, and the holds. The log records each download and what you searched for.

# When an administrator leaves

::: card
| Procedure | |
|---|---|
| Purpose | Make sure that someone who could change everything can't get back in |
| Who | Another administrator, with whoever looks after Azure and Entra ID |
| When | The same day. Before they're told, if they're leaving on bad terms |
| Time | 1 hour |
:::

An administrator can leave a way back without breaking a rule: a role for a second account, or a build that still sends files. Brigalow records what's done inside it. It can't see Azure, Entra ID or your repositories, so check those too.

**Before you start.** Make sure that another person is an administrator, and that they've signed in this week.

**In Brigalow**

1. Block them, as in SOP 3. Their sessions and the API tokens they made stop straight away.
2. Open **Audit log**, choose **Sign-ins and access**, and search for their name. Choose **Filter**, set **From** to at least three months ago, and choose **Show**. Look at every **Changed access** entry, and ask of each person:
   - Do they really work here, and did somebody ask for that role?
   - Is it a second account of the person who's leaving?

   Take the role away if you can't tell (SOP 2). **Block an account that nobody can explain.** Any administrator can unblock the person again, so do this straight after step 1.
3. Choose **Keys and settings** in the same log, and search for their name again. Look for policies, how long files are kept, and release windows you didn't expect.
4. Open **Users**. Turn off API tokens nobody can explain, whoever made them. Under **Builds that need no token**, check that each build is still wanted.
5. On their page, choose **See their signed files**. If they left on bad terms, look at what they approved in the last weeks, and stop anything that's wrong (SOP 4).

**Outside Brigalow**

6. In Entra ID, take them out of the four Brigalow groups. Then check who **owns** those groups and the **Brigalow** app registration, because an owner can add people. Check that the app registration has no client secrets or certificates: Brigalow doesn't use any.
7. In Azure, remove their roles on both resource groups and on the subscription. **Owner** and **Contributor** can change what the site runs.
8. Find the private folder (`app-command`, `state.json`, `entra.json` and the rest), and change who can open it. They may have a copy. It has no passwords in it, and it's no use without a role in Azure.
9. Check `app-command` and `pipelines.json` for networks and builds that nobody can explain, then run `app-command` once. If the rules that run are different from the last time, the audit log says **Started with different rules**, and which ones.
10. For each trusted build, check who can change its branch, and remove the person who's leaving (*Administrator Guide*, guide 12).
11. If they could read the vault or run set-up jobs, replace the passwords (SOP 18). They could never copy the signing key.

**Check it worked.** Nobody but the people on your list has a role in **Users**. Nothing in the audit log is from their account after the time you blocked it, except refused attempts.

**In the next week,** look at **Sign-ins and access** each day. An attempt from a blocked account is recorded.

**Record.** The ticket, the date and time, each account you changed, and who checked Azure and Entra ID.

# Cut off a build that someone else may be using

::: card
| Procedure | |
|---|---|
| Purpose | Stop a build's token or identity that has been stolen, and find what was sent with it |
| Who | Administrator, and whoever runs the server if the build needs no token |
| When | Straight away |
| Time | 10 minutes, then as long as it takes to look through the files |
:::

Whoever has it can send files as that build. They can't approve anything, see other people's files, or get past the checks. **A plain, harmless script is signed without a person, unless you've chosen that a person reads every one,** so start with those.

**Stop it**

1. **If the build uses an API token,** find it on the **Users** page. Choose **See what it did** beside it first, and keep that page open: the link goes when the token does. Then turn the token off (*Administrator Guide*, "Turn a token off"). It stops at once. If you can't, block the person who made it (SOP 3). That stops it too.
2. **If the build needs no token,** first stop it where it comes from: turn off the pipeline in Azure DevOps, GitHub or GitLab, and lock its branch. Nobody can get a new identity then. One that's already out works until it ends, which is never more than an hour.
3. To stop that one as well, take the build out of `pipelines.json` and run `app-command`. That takes a minute or two.
4. **If you can't do either,** and files are being signed that shouldn't be, stop the signing key (SOP 9). That stops signing for everyone.

**Find what was sent**

5. **For a build that needs no token,** open **Scripts**, choose **All**, and search for the pipeline's name. **For a token,** use the page you kept open in step 1. If you didn't, open **Audit log** and search for the name of the person who made it. Either way, you see everything it sent, signed or not. Compare the times and tickets with the runs in your build system. **A file with no run behind it is the one to worry about.** Brigalow records which build and run an identity names. It doesn't record the address it came from.
6. **Reject the ones that are waiting for a reviewer.** Cutting off the build doesn't take them away, and a reviewer could still approve one. If a file says **Waiting to sign**, open it and choose **Stop this file**. Otherwise it's signed as soon as the service it needs is back.
7. Stop any signed file that shouldn't have been (SOP 4).

**Start again**

8. Find out how it got out. For a token, make a new one and put it straight into the build system's secret store. For a build with no token, check who can change the branch and the pipeline's file, then trust it again.

**Check it worked.** The build's next attempt is refused. The audit log says **Tried to use Brigalow, but was refused**, and why.

**Record.** The time you found out, the time it stopped, and the list of files.

# Take over another team's scripts

::: card
| Procedure | |
|---|---|
| Purpose | Give a new team what it needs when another one closes down, moves on or hands over its scripts |
| Who | An administrator, with somebody from each team |
| When | Before the old team's people leave, if you can |
| Time | 1 hour for about 50 scripts |
:::

Signed scripts go on working whoever leaves. **But the new team sees nothing in Brigalow at first,** because people who upload see only their own files.

**If somebody on the new team is an approver, a project administrator or an administrator,** hand them the files (SOP 29), and skip steps 4 and 5. They can open everybody's files already, and they get the emails from then on. Nothing has to be sent again. Use steps 4 and 5 for people who only upload.

**Find out what there is**

1. Open **Scripts**, choose **Signed files** and search for each person on the old team, for the names of their pipelines and repositories, and for a ticket number they used. For files that came with an API token, choose **See what it did** beside the token on **Users**. Choose **Download for Excel**. The columns **Approved by**, **Ticket or change number** and **Link** say who approved each script, and where it's written down.
2. In the spreadsheet, leave out the rows where **A newer file with this name was signed** has a date. Those are old versions.
3. Ask the old team where each script runs, and who relies on it. Brigalow doesn't know. `Get-SigningReport.ps1` finds copies in shared folders (*Administrator Guide*, guide 5).

**Hand over the files**

4. Get the originals from the old team's repository. If there isn't one, open each script's page and choose **Download the original**. **Do this before Brigalow deletes its copies.** The **Retention** page says when. If only a signed copy is left, the *User Guide*, guide 4, says how to turn it back into an original.
5. Have whoever will look after them send all of them once, unchanged, with the ticket number of the handover. For many, send a folder (*User Guide*, guide 12). **Of the people who only upload, only the one who sent a script sees it and gets its emails.** If two people share the work, have both send them.
   - Harmless ones are signed by themselves, unless you've chosen that a person reads every one.
   - For the others, the reviewer sees **This exact file was approved before**, with who did it. **They still have to read it:** it's a chance to ask whether anybody needs it.
   - Nothing is marked as replaced, because it's the same version. The copies already on computers are still fine.

   From then on, they find those scripts under their own name, and get the emails about them.

**Move what isn't a file**

6. **Reviewers.** On **Policies**, look at **Who approves** for the ones in use. If they name people from the old team, make new policies without them (SOP 7). Do this before the builds, because a new automatic policy needs new API tokens.
7. **Builds.** Under **Builds that need no token** and **API tokens** on the **Users** page, look for the old team's. If its repository moves, take the old build out of `pipelines.json` and add the new one (*Administrator Guide*, guide 12). Have an administrator make new tokens, put them in place, and turn off the old ones. Blocking somebody stops theirs at once, so do this before step 8.
8. **People.** Block everybody who has left (SOP 3). Take away roles that the others don't need any more (SOP 2).

**Keep the evidence**

9. The old team's uploads, approvals and reasons stay in the audit log and on each script's page for good, under their names. If anybody may ask about them later, put the files themselves on hold (SOP 25).

**Certificates.** The signing certificate belongs to your organisation, not to the team, so nothing changes. A script with a timestamp goes on working after the certificate ends. If your scripts don't have timestamps, sign them again when the certificate is replaced (SOP 8).

**Check it worked.** Somebody on the new team opens **Signed files** and finds every script on the list. Their build signs one file.

**If it goes wrong.** If a script was missed, an administrator or auditor can still find it by the old team's names, and send its original to the new team.

**Record.** The spreadsheet from step 1, the date, who handed over and who took over, and any script that nobody wanted.

# Hand over a leaver's files

::: card
| Procedure | |
|---|---|
| Purpose | Make sure that somebody hears about the signed files of a person who has left or changed jobs |
| Who | Administrator, with the leaver's manager |
| When | In their last week if you can, or after SOP 3 |
| Time | 10 minutes |
:::

Signed files go on working whoever leaves. But nobody hears if one is stopped, and nobody says whether it's still needed.

**Before you start.** Ask their manager who takes over. It has to be somebody who can open the files: an approver, a project administrator or an administrator. **Don't give somebody the Approver role only for this.** They could then approve other people's files. If the right person only uploads, use steps 4 and 5 of SOP 28 instead.

1. Open **Users** and choose the leaver's name. Near the bottom, it says how many signed files they look after. Choose **See the files** to look through them.
2. **If everything goes to one person,** choose the **New owner** on that page, then **Hand over**.
3. **If it goes to several people,** open the list of files and choose **Hand files over**. Tick the files for one person, choose the **New owner** and choose **Hand over**. Do that again for the next person.
4. Ask the new owners to open **Signed files** and check that they know what each file is for. If nobody does, decide together whether to stop it (SOP 4).

**Check it worked.** The leaver's page doesn't mention signed files any more. In the **Audit log**, there's an entry for each file with the old and the new owner. If email is on, each new owner has one email.

**If it goes wrong**

| What you see | What to do |
|---|---|
| **They can't look after these files** | The person you chose is blocked, or can't open one of the files. Nothing was changed. Choose somebody else |
| The number on the leaver's page isn't zero | One of their files was signed after you did this, or the work was interrupted. Do step 2 again |
| You chose the wrong person | Hand the files over again from that person's page. If they had files of their own, tick only the right ones in **Signed files** |

**What doesn't change:** who uploaded and who approved each file. A search for the leaver in **Signed files** still finds them.

**Record.** The ticket number, who took over, and how many files.

# Review whether signed files are still needed

::: card
| Procedure | |
|---|---|
| Purpose | Make sure that somebody has looked at each signed file again, and that files nobody needs are stopped |
| Who | Administrator. An auditor can check it |
| When | Every three months, if owners are asked about their files |
| Time | 30 minutes, and a minute or two for each file's owner |
:::

Brigalow asks the owners and writes down what they say. **It doesn't stop anything by itself, and it can't tell whether an answer is true.** This review is where somebody looks at the answers.

**Before the first time.** Choose how often owners are asked (*Administrator Guide*, guide 13). Twelve months is a good start. Hand over the files of people who have left first (SOP 29), and tell owners what's coming.

1. Open **Signed files**, choose **Filter**, and type `none` under **Owner**. Give each file that matters an owner. Stop the ones that nobody needs (SOP 4).
2. Choose **Overdue**, and take `none` away. Ask each owner why. If they've changed jobs, hand the file over.
3. Choose **Download for Excel**. Sort by **Last answer**. Look at answers that are the same for many files, or that say nothing, such as "yes". Ask about a few.
4. **If a file has been overdue for three months and nobody can say what it's for,** decide whether to stop it. Ask the service desk first whether anything runs it. Stopping can't be undone, and copies already on computers still run.
5. Open **Numbers for a period**, set the last three months, and note **Overdue now** and how many were answered.

**Check it worked.** **Overdue** has fewer files than last time, and each one that's left has a reason in your record.

**If it goes wrong.** If an owner stopped a file that somebody needs, it can't be brought back. Somebody has to change it a little, such as a comment, and have it checked and approved as a new file.

**Record.** The spreadsheet, the two numbers, what was stopped, and why anything is still overdue.

# Set up a new team

::: card
| Procedure | |
|---|---|
| Purpose | Give a team a project of its own, so that other teams don't see its files |
| Who | Administrator, with a key custodian and whoever runs the server |
| When | A team asks, with a ticket |
| Time | 30 minutes, without the wait for a certificate |
:::

**Before you start.** Get a list of who uploads, who approves and who checks, from the team's manager. You need two approvers who don't only approve each other's files. Check that no old server is still running if you've just upgraded to 1.122. The *Administrator Guide*, guide 15, says what other teams can still find out. Make sure that the team knows.

1. On **Overview**, choose **Create a project**. Note the project's ID from its page.
2. Choose the names of its two policies, such as `payroll-auto` and `payroll-review`.
3. Have whoever runs the server let people upload to it. If groups give the roles, have them added in the same change.
   - **On Azure:** add the project to `projects.json`, and `--projects "$W/projects.json"` to `app-command` if it isn't there yet. Run `source "$W/app-command"`. At the end, it prints the ID of the project's key. **Store the private folder again,** because it has that ID now (*Azure Deployment Guide*, section 12).
   - **With Docker or Kubernetes:** add a `[[intake.bindings]]` block to `config.toml`, and restart Brigalow.
4. Have a key custodian add the project's key on **Keys** and load a certificate (*Administrator Guide*, guide 4). On Azure, they need the ID from step 3. Then make the two policies with that key, and exactly the names from step 2. Until the first policy is there, Brigalow doesn't take the team's files. With only one, files that need the other end as **Couldn't finish**. Their **Scripts** page says both, and who has to do what.
5. Without groups: open each person's page on **Users**, open **Roles in one project**, and tick their roles.
6. **On the same page, untick their roles for the whole organisation, and choose Save access.** If a group gives one, take them out of it in your sign-in service, then choose **Only sign them out**.

**Check it worked**

- On **Users**, open the line that says how many people see every project's files. Nobody from the team has **Every file, in every project** beside their name. Nobody from the team is in one of the groups under it either, also if they haven't signed in yet.
- **Check who has these roles** says nothing about the project, and **Policies** names nothing that's missing.
- Somebody from the team uploads a harmless script and gets it signed. Then they upload one that needs a person, and a colleague approves it.
- They open the address of a file from another project. It says **Page not found**.

**If it goes wrong.** If people lose access that they need, give them back what they had. The spreadsheet from **Users** before the change says what that was. Nothing about their files changes.

**Record.** The ticket, the project's name and ID, who has which role, and who checked it.

# Move somebody to another team

::: card
| Procedure | |
|---|---|
| Purpose | Close the old team's files to somebody, and open the new one's |
| Who | Administrator, plus whoever manages groups |
| When | On the day they change |
| Time | 5 minutes |
:::

1. Open **Users** and choose their name.
2. If the page says that they look after signed files, choose a **New owner** from the old team, then **Hand over**. Do this first. Afterwards they may not be able to open them.
3. Under **Roles in one project**, untick the old project's roles, tick the new one's, and choose **Save access**. They're signed out straight away, in every browser.
4. **If a group gives the role,** change their groups in your sign-in service, then choose **Only sign them out**.
5. Ask them to sign in again.
6. Open **Approvals**. If they'd approved a file of the old team that isn't signed yet, that approval stops counting. Ask another approver there to look.
7. On **Users**, look whether **Check who has these roles** now names the old project.

**Check it worked.** **What their roles come to**, on their page, names only the new project. They open **Scripts**, and the old team's files aren't there, apart from ones they sent themselves.

**What they keep.** They still see files that they sent for the old team, and every copy that they've downloaded. If that isn't acceptable, give them a new account, and block the old one.

**Record.** The ticket, both projects, and who took over their files.

# When somebody leaves a team

::: card
| Procedure | |
|---|---|
| Purpose | Close everything to a leaver, and keep the team able to work |
| Who | Administrator |
| When | On the day they leave, straight after SOP 3 |
| Time | 10 minutes |
:::

1. **Block them first** (SOP 3). One block closes every project at once, whichever roles they had.
2. Take them out of every group that gives a role, also the ones for single projects. They're on **Users**, under **Groups that give a role in one project**.
3. Look at **Check who has these roles** on **Users**. If the project has only one approver left, or nobody who can upload, ask the team's manager who takes over, and give them the role in that project. **Don't give somebody the Approver role for the whole organisation only to fill the gap.** They'd see every team's files.
4. On **Policies**, look whether a policy of the project names them as a reviewer. If it does, make a new one (SOP 7), because a policy can't be changed.
5. Hand over the signed files they look after (SOP 29). The new owner needs a role in each file's project. If files belong to several projects, hand over each project's files by itself.

**Check it worked.** Their page says **Blocked**. **Users** has nothing about the project under **Check who has these roles**.

**Record.** The ticket, who took over, and the new policy if you made one.

# Stop using teams, or go back to a version without them

::: card
| Procedure | |
|---|---|
| Purpose | Go back to roles for the whole organisation, without locking anybody out or showing files by accident |
| Who | Administrator, and whoever runs the server |
| When | You don't want teams any more, or you have to go back to a version before 1.122 |
| Time | 20 minutes, and the time that SOP 14 takes |
:::

**Before you start.** Ask whoever owns the system whether everybody may see every team's files again. That's what a role for the whole organisation means. **If they may not, don't give those roles back,** and accept that the people in teams can't get in on the older version.

1. Open **Users** and choose **Download for Excel**. **Roles in one project from groups**, **Roles in one project given in Brigalow** and **Whose files they can see** say who had which role in which project. The older version can't tell you, and the next upgrade doesn't bring them back if the database goes back too.
2. Check that two administrators have that role for the whole organisation. They're the way back in.
3. **Take the list of groups out of the settings.** It's `group_projects` in the identity file. On Azure, take `--teams` out of `app-command`, and add `--turn-off teams` for this one run. An older version won't start with it.
4. Restart Brigalow. Each person loses the roles from those groups at their next sign-in.
5. For each person who's allowed to see everything, tick their roles for the whole organisation on **Users**, and untick the ones in projects.
6. **If you're going back to an older version,** go on with SOP 14, "If it runs but isn't right, go back". Version 1.122 changes the database, so you need the copy from before the upgrade. That copy has the roles of that time. Compare them with your spreadsheet before you let people in: somebody you moved into a team since has their old role for the whole organisation there.

**Check it worked.** **Users** has no line about people who see every project's files, and no section for groups of one project. On an older version, look at who's under **Waiting for access**. Those are the people who only had roles in projects.

**If it goes wrong.** If the older version doesn't start and its log says **invalid identity configuration**, step 3 was missed. If it says **database startup failed**, it's on the newer database. It needs the copy from before the upgrade (SOP 14).

**Record.** The change number, the spreadsheet, and who decided that people may see everything again.

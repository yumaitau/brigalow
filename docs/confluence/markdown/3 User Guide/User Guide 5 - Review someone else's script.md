# User Guide 5 - Review someone else's script

## 5.1 Who this is for

Anyone with the **Approver** role. If yours is in one project, you review that project’s files. You’re the last person to look before your organisation puts its name on this script, so take the time you need.

For a Word, Excel or PowerPoint file, read guide 8 as well. For a program or installer, read guide 10.

![Reviewing a script](images/guide-review.png)

*Figure 1. Reviewing a script*

## 5.2 Open a script to review

1.  Choose **Approvals**. The orange number is how many are waiting for you.
2.  Under **Waiting for you**, choose a file. The most urgent is first, and **Review the next file** opens it.
    - **Changed since it was last signed** means there’s an earlier signed version, and the file’s page shows what’s different.

    - **Changed since it was rejected** means a reviewer said no to the last one. Its page says why.

    - **A build sent this** means Brigalow doesn’t know who wrote it. If you wrote it, or changed it last, ask somebody else to decide.

      ![When a build sent the script](images/from-a-build.png)

      *Figure 2. When a build sent the script*

    - **API token made by** someone means a script or a build system sent it, using a token that person made. They can’t approve it. Brigalow can’t tell who used the token. If you did, or you wrote or changed the file, ask somebody else to decide.

      ![When it came through an API token](images/from-a-token.png)

      *Figure 3. When it came through an API token*

![The Approvals page](images/approvals.png)

*Figure 4. The Approvals page*

## 5.3 If a build sent the file

The file’s page has **Where it came from**: the repository, the branch or tag, the commit, the environment, the workflow or pipeline, and the run. The build system vouches for these, and Brigalow checked its signature, so the sender can’t make them up. The commit and the run are also beside the buttons, except on a phone.

![Where a file from a build came from](images/build-origin.png)

*Figure 5. Where a file from a build came from*

1.  Check that the repository, the branch and the environment are the ones you expect.
2.  Choose the commit to see who changed what, and who approved it there. You need your own access to that repository. There’s a link for GitHub.com, for GitLab, and for code kept in Azure DevOps. For anything else, search for the commit yourself.
3.  Read the file here too. **These facts are about the build, not about what’s in the file.** A build can change a file, or make one that isn’t in the commit.

| If you see | What it means |
|----|----|
| **Not known** | The build system didn’t say, or Brigalow didn’t keep it yet when the file came. Azure DevOps never says which environment it was. Ask the team if it matters |
| *Brigalow doesn’t know which one* | A build sent it, and nothing was kept about which. Treat it like a file from somebody you have to ask |
| *not protected* after the branch | People may be able to change that branch without anybody’s approval. Ask your administrator if it should be trusted |
| No **Where it came from** at all | A person or an API token sent it. A repository or commit in a ticket number or a description is only what somebody typed |

- **The names of the workflow and the environment** are whatever the team called them. An environment called *production* doesn’t prove that anybody approved it.
- **If the same file comes from two builds,** each has its own page with its own commit. Once it’s signed, later builds of the same pipeline collect that copy and send nothing, so the page goes on naming the build that sent it.
- **For a folder,** the page also says if every file in it came from the same build. Then you only have to check the commit once. If it doesn’t say so, check each file’s.

## 5.4 If a build sent only a fingerprint

Some requests come from a build system that sends only a file’s fingerprint. Brigalow doesn’t have the file, so you can’t see inside it, and the checks haven’t looked at it.

1.  Look at **Where it came from**. Check that the repository, branch and environment are the ones you expect. Brigalow checked these, so the sender can’t make them up.
2.  Don’t rely on **What the sender says**. Nobody has checked it.
3.  Ask the person releasing it what’s in it, and whether they’re expecting it.

![A file from a build system. It shows where the file came from, and what nobody has checked](images/build-request.png)

*Figure 6. A file from a build system. It shows where the file came from, and what nobody has checked*

## 5.5 Read the script

![A script waiting for a decision](images/review.png)

*Figure 7. A script waiting for a decision*

1.  Look at **What the checks found**. Choose a line number to jump to that line.
2.  If there’s **What it ran on Windows**, look at that too. It lists each command with what it was really given, which helps when a script hides something. It can’t show everything, and a script can add made-up lines to it, so don’t stop there.
3.  Read all of **Source**. Don’t stop at the lines that were flagged.
4.  If it’s very long, it’s split into pages. The bar at the bottom tells you if you’ve only seen part of it.
5.  For a very long script, choose **Download the original** and read it in an editor. It’s saved as a text file, so it can’t run by accident.

Then ask yourself:

- Do I understand what every line does?
- Is this the right person to be asking for it?
- Would I be comfortable with it running on every computer that trusts our signature?

If the answer to any of these is no, reject it or talk to the author first.

## 5.6 If an earlier version was signed

Brigalow compares the new script with the last version that was signed. The two need to have the same name. If both came in folders, they also need to have been in the same place.

![What changed, and which finding is new](images/review-changes.png)

*Figure 8. What changed, and which finding is new*

- **What changed since it was last signed** shows every line that was added or removed. The part of a line that’s different is underlined, even if it’s only a space or a letter that looks the same.
- **Nobody has read that version** means it was signed automatically. Read the whole script, not only what changed.
- **This exact file was approved before** means nothing in it has changed since a reviewer approved it. Brigalow can still tell after it’s deleted its copy. Check that it’s still needed, and that you still agree.
- If Brigalow has **deleted its copy** of the last version and this file is different, it can’t show what changed. Read it as new.
- **New** beside a finding means the last version didn’t have it. Read the other findings too, because the code they’re about may have changed.
- **The page compares it with the last version that was signed.** If somebody tidied up the whole file, it says how many lines differ only in the spaces at their start or end, and shows the others. In PowerShell, spaces like that only matter inside text that goes over several lines.
- **The same uploader has since sent another file with this name** means this one may be out of date. Read the newer one too, before you decide. If it replaces this one, reject this one and say so. Files that came in two different folders have to have been in the same place.
- **A reviewer rejected an earlier version** says who and why. Check that it’s been fixed. If it hasn’t, reject this one too.

![A file that’s exactly the same as one approved before](images/review-same.png)

*Figure 9. A file that’s exactly the same as one approved before*

![An earlier version was rejected, and why](images/review-refused.png)

*Figure 10. An earlier version was rejected, and why*

> **Warning:** **A small change can use something that was already there.** A new line that deletes `$folder` looks harmless until you see what `$folder` is. The whole script is always further down the page.

For an Office file, only the code and forms are compared. Cells, text and pictures aren’t.

## 5.7 What to look for

| Look for | Why it matters | Ask |
|----|----|----|
| Names of servers, or `*` | It may touch more than the author meant | Which computers should this run on? |
| Deleting or overwriting | It may not be reversible | What’s the backup? Does it list what it will delete first? |
| Another file that it runs or loads. The page says **It isn’t part of this one** | You’re approving only this file. Whoever can change the other one decides what runs | Have you read the other file too? **Signed doesn’t mean read:** if the checks found nothing risky, nobody did. `AllSigned` checks scripts and modules, but not `.exe`, `.cmd`, `.dll` or text files. Who can change that folder? |
| Web addresses | What’s there can change after you approve | Can the content go in the script instead? |
| Passwords or keys. Brigalow points out ones it recognises | Everyone who can read the script can read them. If one is real, reject the script | Has it been changed? Can it use a managed identity or a vault instead? |
| Services stopping or restarting | People may be using them | When will it run? |
| Text you can’t read | It may be hiding something | What does this part do, in plain words? |
| A name with a look-alike letter, or a character nobody can see | Two names can look the same and be different things | Why isn’t this an ordinary letter? |
| Something the ticket doesn’t mention | It may have been slipped in | Why is this here? |

## 5.8 If it uses another script or module

A script can be harmless in every line you see, and still do what another file says. `Remove-Item (Get-OldFolder)` deletes whatever `Get-OldFolder` names, and that function may be in a module beside it. A module that only names a folder has nothing risky in it, so Brigalow signs it with nobody reading it.

**When you review the script,** the box **It uses files that nobody has read** names the signed files that only the checks have looked at. Open each one and read it before you approve. If one is wrong, choose **Stop this file** on its page. If another one is signed while you’re reading, your approval isn’t saved, and the page asks you to look at that one first.

![Two files that this script uses, and nobody has read](images/never-read.png)

*Figure 11. Two files that this script uses, and nobody has read*

**When one of those files changes later,** it comes to a reviewer, even if nothing in it is risky. The box **Scripts that need approval use a file with this name** links to them. Ask what each one does with the new version, not only whether the file looks harmless.

![A script that was approved uses a file with this name](images/loaded-by.png)

*Figure 12. A script that was approved uses a file with this name*

- **You’re asked once for each version.** After you approve one, exactly the same file doesn’t come back to you.
- **It looks for the file’s name in the approved scripts of the same project,** and follows a module’s manifest. So another team’s `Common.ps1` can come to you as well, and so can a file that’s only mentioned in a comment. Names that say what they’re for, such as `Payroll-Common.ps1`, avoid most of that.
- **It can’t see a name that isn’t written in the script,** such as `. $file` in a loop over a folder, or one that’s put together from parts. Treat a script like that as if everything in the folder were part of it. **PowerShell also finds installed modules by itself,** with no `Import-Module` in the script. Ask for that line, and then Brigalow can see the name.
- **Once Brigalow has deleted its copy of an approved script,** it only goes by what the checks noted. That has the scripts and modules it loads, but not settings files (`.psd1`) that it reads. For a module that only a manifest names, it needs its copy of the manifest too.
- **A signature doesn’t cover a file’s name.** Someone who can change files where the script runs could rename another signed file, or put back an older one. So limit who can change that folder. For a script that deletes or overwrites, ask for the other file’s code to go in the script itself.

## 5.9 If it’s an older version, or like one that was stopped

The checks tell you about these, because the code alone doesn’t look wrong.

- **This is exactly a version that was signed before, and a newer one has been signed since.** Someone may be putting back a version with a known problem, or going back to one that worked. Ask which, and what was wrong with the newer one. **What changed since it was last signed** compares the two. Approve it only if you’d want the old version back.
- **Has all the code of a file that someone stopped after it was signed.** The box **Someone stopped a file with this code** has the reason they gave, and links to that file. Approve it only if what was wrong has gone. Whoever sent it can’t see the box, because it may not be their file. The box also shows if the other file was stopped while this one was already waiting.

You’re asked about each exact file once. After you approve one, sending the same file again doesn’t come back to you, unless something newer has been signed or stopped since.

![A file with all the code of one that was stopped](images/like-stopped.png)

*Figure 13. A file with all the code of one that was stopped*

These only look for the same code. **Someone who rewrites a harmful line won’t set them off,** so read the script as usual.

## 5.10 If a name has a look-alike letter

Some letters from other alphabets look exactly like ours. A script can use one to have two variables that both look like `$path`, and use the one you don’t expect. **What the checks found** says:

> A name uses a character that can look like an ordinary letter, digit or dash: p\<U+0430\>th

The part in angle brackets is the odd character’s code. Here, it’s standing in for the `a` in `path`. The line number is the first place that name is used, and there can be more. **Source** shows the character as it is, so it looks ordinary there.

1.  Go to that line, and look for the same name further down. To be sure which is which, download the original and search it for the name, typed with ordinary letters. Turn on **Match case**, so the search skips the odd ones.
2.  Ask the author how it got there. Copying from a web page or a chat can do it by accident.
3.  Reject the script, and ask for the name to be typed again with ordinary letters. Accents, such as é, are fine.
4.  If they can’t explain it, tell your security team.

Characters nobody can see, and spaces that aren’t ordinary ones, are marked in **Source** and in what the checks found. Each is shown by its code, such as `⟨U+200B⟩`. One may be an accident, often from a web page or a document. **A long row of them can be a hidden message** that other code reads, in text that would otherwise look empty. Ask what it’s for, and reject the script if nobody can say.

**To take one out of your own script:**

1.  On the script’s page, read what the checks found. It names the character and its first line, such as *Has a character nobody can see: U+200B, a zero-width space*, on line 12.
2.  Open your original in Visual Studio Code, and press **Ctrl+H**.
3.  Turn on **Use Regular Expression**, the button that looks like `.*`. In **Find**, type a backslash, then `u`, then the code after `U+`: `\u200B`. If the code has five characters, put it in braces: `\u{E0100}`.
4.  For a space that isn’t ordinary, type an ordinary space in **Replace**. For anything else, leave **Replace** empty.
5.  Choose **Replace All**, save the file and upload it again. If nothing else needed a reviewer, it’s signed straight away.

Some languages need these characters. Persian and several Indian languages use a joiner inside words, and so do some emoji. Those scripts are fine, but a reviewer reads them first. Arabic, Hebrew and Hindi text that doesn’t use one is signed as usual.

![The last line looks empty in most editors. Here, each hidden character is shown](images/hidden-text.png)

*Figure 14. The last line looks empty in most editors. Here, each hidden character is shown*

Most emoji aren’t marked. One that’s made by joining others, such as a family, is, because the joiner can’t be seen. Text in quotes and comments can be in any language, so only invisible characters are pointed out there. **Source** always shows code in the order PowerShell reads it, so Hebrew and Arabic run from left to right on this page.

## 5.11 Approve a script

1.  Choose **Approve this script** at the bottom of the screen.
2.  It’s signed in a few seconds, unless your organisation needs a second approval.

**How many people have to approve it can depend on the kind of file.** Your organisation may ask for two people for a program and one for a script. Each file’s page says what that file needs, also in a folder with scripts and Office files.

**If it needs two approvals,** the page says how many it has and who gave them. When the last one comes, Brigalow checks that everyone who approved it earlier is still an approver. If it can’t tell, that approval no longer counts, and the page says whose it was. The file waits for one more.

**If you’re asked to approve the same file again,** your sign-in hadn’t confirmed you for 12 hours when Brigalow checked again. It does that when the last approval comes, and before it signs a file that had to wait for a service. Read it again, and approve it if you still agree. If you’ve seen a problem since, reject it and say why.

**If you approved a file and then notice something wrong,** open it again. While it’s waiting for someone else, it says **Changed your mind?** and you can still reject it. That stops it at once, whoever else has approved it. Once it’s signed, choose **Stop this file** instead.

![You can reject a file you’ve already approved, until it’s signed](images/changed-mind.png)

*Figure 15. You can reject a file you’ve already approved, until it’s signed*

**If somebody else may be reading it,** the page says who opened it and when. Where one approval is enough, that saves you both from reading the same file. **Review the next file** skips files that another reviewer opened in the last half hour, in a folder and on **Approvals**. The list on **Approvals** says who has a file open. It’s only a hint: you can still decide, and Brigalow forgets it when it restarts.

![Another reviewer has this file open](images/opened-by.png)

*Figure 16. Another reviewer has this file open*

**If somebody else has sent the same file,** the page says so, and whether theirs has been signed since. That happens when a colleague steps in for somebody. Nothing in it is different, but each request needs its own decision. Approve this one if its author still needs a signed copy. If not, reject it and say that it isn’t needed any more. If a build sent it and still needs it, approve it: a file that a reviewer rejected stays rejected for that build.

![The same file has been signed since, for a colleague](images/same-file.png)

*Figure 17. The same file has been signed since, for a colleague*

**If you’ve been away,** the ones that close soonest are at the top. The list shows the ticket or change number the uploader typed, so an incident number stands out. Those are their words, so check anything that sounds urgent. After each decision, the button at the top takes you on to what’s left. Requests that were withdrawn, or that nobody decided in time, are gone from the list.

**If the list says *They’ve sent a newer one since*,** the same person has sent another file with that name. Open both before you decide. The newer one may replace it. **If the list says that it’s signed already,** ask whether anybody still needs the older one. Signing that now would bring it back.

## 5.12 Reject a script

1.  Choose **Reject this script**.
2.  Type your **Reason**. Say what’s wrong and what would fix it.
3.  Choose **Reject this script** again. Brigalow doesn’t take a single word, such as “no”. The author has only your reason to go by, and so does anyone who asks later why it took so long.

The author sees your reason, your name and the time. Everyone else who can open the script can too, so don’t put anything private in it.

| Instead of | Write |
|----|----|
| “Too risky” | “It restarts the service on every server. Name the three it should run on” |
| “No” | “It deletes profiles without listing them first. Add a preview, then ask for confirmation” |

One rejection stops the request, even if someone else has approved it.

**You may see *Checking that you still have access* for a moment** after you choose a button. Brigalow asks your organisation’s sign-in again if it hasn’t in the last five minutes, then saves your decision. If it says nothing was saved, go back and try again in a few minutes.

**If you’re signed out while you’re reading,** your decision isn’t saved. Sign in again, and Brigalow takes you back to the file. A reason you’d started typing is still there when you choose **Reject** again, as long as you use the same browser tab.

**If someone decides before you do,** a box in the corner says **There’s news about this file** within a minute or two. Nothing else changes until you choose **Show what’s new**. If you choose a button before that, it says **This was already decided**, who decided and what they said. Your choice isn’t used. If they approved something you’d have rejected, open the file and choose **Stop this file**.

## 5.13 If a signed file needs a reviewer

Brigalow checks signed files again each day. When its rules change, a script it signed by itself may be one that would now go to a person. It asks you to read those.

![A signed script that needs a reviewer](images/needs-a-reviewer.png)

*Figure 18. A signed script that needs a reviewer*

1.  Open **Scripts**, choose **Signed files**, then **Needs a reviewer**.
2.  Open one and read all of it. **What we found** links to the line. You can’t do this for your own.
3.  If it’s fine, choose **I’ve read it, and it’s fine** at the bottom.
4.  If it isn’t, choose **Stop it** and say why. Whoever uploaded it sees your reason.
5.  Tell your IT security team about one you stopped. Copies already on computers still run.

Nobody can download a file you’ve stopped, and you can’t undo it. Brigalow won’t sign the same file again either, so check that you have the right one.

## 5.14 If you find something wrong later

You can stop a signed file even if you or someone else approved it. Open its page and choose **Stop this file** at the bottom. You need to be a reviewer, an administrator, or the person who uploaded it or looks after it now. Say why. Nobody can download it after that, and you can’t undo it. It stops every signed copy of the same file, and Brigalow won’t sign that file again. If Brigalow says **You can’t stop this one**, nothing was stopped, not even your own copy. Somebody else may have exactly the same file, and it would be stopped for them too.

**If the file is harmful, tell an administrator straight away.** An approver in a team can’t stop another team’s copy. An administrator has to, and that stops every copy.

Copies already on computers still run, so tell your IT security team as well.

## 5.15 If you can’t see the buttons

- It’s your own script. The page says who can decide.
- The page says it **can’t be signed**, because your organisation has turned off the key or its certificate has expired. It comes off your list by itself within a few minutes. Whoever sent it can send it again once there’s a new key. **Don’t reject it to clear your list,** because a build that sent it would take that as a no to the file itself.
- Your organisation has named particular reviewers, and you aren’t one of them.
- You sent the file for a project where you aren’t an approver. Your role may be for another project.
- It was blocked. Nobody can approve a blocked script.
- You’re a key custodian. Custodians can’t approve anything.

## 5.16 If you make a mistake

- **You approved it, and it’s still waiting for someone else.** Open it again and reject it.

- **You rejected the wrong script.** Open it again, choose **It was a mistake** and say why, such as which script you meant. One word isn’t enough, because the next reviewer goes by it. Only you can do that. The script isn’t opened again: whoever sent it gets an email, and can upload it again unchanged. A build sends it again by itself the next time it runs. Then a reviewer has to decide, and that can be you. Your rejection, its reason and the correction all stay in the audit log.

  ![What you see on a script you rejected](images/mistake.png)

  *Figure 19. What you see on a script you rejected*

- **You approved the wrong script, and it’s signed.** Open it and choose **Stop this file**, then tell your IT security team straight away. The signed copy keeps working wherever it’s been saved.

If a file moves from your list to **Recently decided**, its author may have withdrawn it. It says so there and on its page, with their reason if they gave one. If you had it open and chose something, your choice isn’t used, and the page tells you. You don’t have to do anything.

# Getting started

## What Brigalow is for

Your computers can be set to run only what your organisation has signed. Brigalow is where you get a PowerShell script checked and signed.

You can get these signed here too, if your organisation has turned them on:

- **Macros** in Word, Excel and PowerPoint files. See guides 7 and 8.
- **Programs and installers,** which end in `.exe`, `.dll`, `.ocx` or `.msi`. See guides 9 and 10.

A signature shows two things: your organisation accepted this file, and nobody has changed it since. On an Office file, it covers only the macros and forms. It isn't a promise that the file can do no harm.

## Who does what

Your role is shown beside your name, at the top right. You can have more than one.

| Role | What you can do |
|---|---|
| **Submitter** | Upload files and download the signed copies |
| **Approver** | Check risky scripts, and all Office macros, programs and installers. Approve or reject them, but never your own |
| **Auditor** | Read every upload and the audit log. Auditors can't change anything |
| **Project administrator** | Create projects and signing policies |
| **Administrator** | Manage people and projects, and read the audit log |
| **Key custodian** | Manage signing keys. Custodians can't upload or approve |

**If it says "in" and a project's name,** such as *Approver in Payroll*, the role counts for that project only. Your organisation keeps teams apart. You see that project's files, and files you sent yourself. Other teams don't see yours. **Everywhere** means every project.

## Sign in

1. Open your organisation's Brigalow address in a browser.
2. Sign in with your work account, the way you do for email. If it uses multi-factor authentication, have your phone or passkey ready.
3. You'll see the **Overview** page.

![The Overview page for a script author](images/overview-author.png)

| You see | What it means | What to do |
|---|---|---|
| **You don't have access yet** | You signed in, but nobody has given you a role | Ask your administrator. They'll see your name under **Waiting for access** |
| **Sign-in didn't finish** | It took more than five minutes, or the browser used the wrong account | Choose **Use a different account** and try again |
| The page won't load | Your network may not be allowed to reach it | Connect to your work network or VPN, or ask your IT team |

![What you see if nobody has given you a role. It names the account you used](images/no-access.png){.part}

You stay signed in for up to an hour. If you leave the page for 15 minutes, it locks, and you sign in again. Two minutes before, a box in the corner says so. Choose **Keep it open**, press a key or move the mouse, and it stays. The box then says **This page will stay open** for a few seconds, and goes. Nothing else on the page closes, and what you were typing stays. Your organisation may have chosen another time.

![The warning in the corner, two minutes before a page locks](images/lock-warning.png)

**Sign out** when you finish on a shared computer. That can sign you out of your other work sites in that browser too.

## Find your way around

| Menu item | What's there | Who sees it |
|---|---|---|
| **Overview** | What needs your attention, and recent uploads | Everyone |
| **Scripts** | Upload files of any kind, search for them and download signed copies | Everyone |
| **Approvals** | Files waiting for a decision. An orange number means some are waiting for you | Everyone |
| **Keys** and **Policies** | The signing keys, and the rules for using them | Key custodians, project administrators, administrators and auditors |
| **Users** | Who can use Brigalow | Administrators |
| **Audit log** | Who did what, and when | Administrators and auditors |
| **Sentinel**, **Splunk** or **SIEM** | Whether your security team's system is getting a copy of the audit log | Administrators and auditors |
| **Threat lists** | Lists of harmful files and addresses that uploads are compared with | Administrators and auditors |
| **Email** | Whether Brigalow's emails are getting through | Administrators and auditors |
| **Retention** | How long files are kept | Administrators and auditors |

If your roles are only in some projects, you won't see the audit log and the pages below it, or **Users**. **Keys** and **Policies** show your projects', if you're an auditor or a project administrator there.

**Help** is at the top right of every page. It has short versions of these guides.

## Emails you may get

If your organisation has turned on email, Brigalow writes to you when something needs you.

| If you | You get an email when |
|---|---|
| Review files | A file needs your decision, then a reminder if it's still waiting and another before it closes. You also get one if somebody else's approval stops counting |
| Upload files | A reviewer approves or rejects your file, or nobody decided in time |
| Send or review a folder | Files in it are waiting for you, once a day. Or your folder is finished |
| Uploaded or downloaded a file that's now blocked | The daily check found something harmful in it, somebody stopped it, or a threat list names something in it. For a threat list, the email asks you not to run it for now, and not to delete it. A list can be wrong. If it turns out to be fine, you get another email |
| Look after a signed file | It's stopped, a threat list names it, or it needs a reviewer. If your organisation asks owners whether files are still needed, you also hear two weeks before one is due, and when it is. All the files that are due together are in one email |
| Are given files to look after | An administrator handed you somebody else's files. One email, however many there are |

Scripts that are signed automatically don't send an email, because they only take a few minutes.

![An email to a reviewer](images/message.png)

**You can't approve from the email itself.** Choose **Read and decide**, sign in, read what's there, then decide on its page.

**To check an email is real,** make sure its links go to the address you normally use for Brigalow. It never asks for your password or attaches a file. If you aren't sure, open Brigalow yourself. Anything waiting for you is there too.

# Get a script signed

## Who this is for

Anyone with the **Submitter** role.

![Getting a script signed](diagrams/guide-sign.png)

## Before you start

- **Finish the script.** Changing it after it's signed breaks the signature.
- **Take out any passwords.** Reviewers, auditors and administrators can read what you upload. If your organisation keeps teams apart, that's your project's reviewers and auditors, and people with those roles for the whole organisation.
- **Check the file type.** This guide is for `.ps1`, `.psm1`, `.psd1` and `.ps1xml`. For Word, Excel and PowerPoint files, use guide 7. For programs and installers, use guide 9.
- **Check how it's saved.** If it has letters outside plain English, such as é, save it as *UTF-8 with BOM*. Guide 4 shows how.
- **Use Windows line endings.** In Visual Studio Code, if it says **LF** at the bottom right, choose it, then **CRLF**. Save it either way. If you don't, opening and saving the signed copy later can break its signature.

## Upload your script

1. Choose **Scripts** in the menu. If the page says **Nothing can be signed right now**, **Some files can't be signed right now** or **Signing isn't set up yet**, ask your administrator before you upload. If it says **Files can't be signed here yet**, nobody has finished setting up your project, and Brigalow doesn't take files for it until that's done.

   ![The Scripts page](images/scripts.png)

2. Drag your files onto the box, or choose them.
3. If you see **Where did it come from?**, leave it empty. It's only for programs and installers.
4. If your team uses tickets, type the number in **Ticket or change number (optional)**. People can search for it later.
5. Choose **Check and sign**.

| Limit | Amount |
|---|---|
| Files in one upload | 20 |
| Size of each script or Office file | 20 MB |
| Size of each program or installer | 50 MB |
| Size of one upload | 100 MB |
| Your files being checked at once | 50 |

**Got more than 20?** Guide 12 shows how to send a whole folder.

**Do you write in Visual Studio Code?** You can do all this without leaving it. See the end of this guide.

If a file isn't accepted, the page says which one and what to fix. The others carry on.

![One script is being checked, and two files weren't accepted. This site takes only scripts](images/scripts-errors.png)

## Wait for the result

The checks usually take a few minutes. The page updates by itself, so you can close it and come back later.

![A script while it's being checked](images/checking.png)

The four steps across the page show where it's up to: **Uploaded**, **Checked**, **Reviewed** and **Signed**. A harmless script skips the review, unless your organisation has a person read every script.

## If it says saving the signed copy could stop it running

Your script has Mac or Linux line endings, the hidden marks at the end of each line. It can still be signed, and the signed copy works. But if someone opens the signed copy in Notepad or Visual Studio Code and saves it, Windows can refuse to run it, even if they changed nothing.

![A script with Mac or Linux line endings](images/line-endings.png)

You can leave it as it is, if nobody will save the signed copy. To fix it:

1. Open your original in Visual Studio Code.
2. If it says **LF** at the bottom right, choose it, then **CRLF**.
3. Save it, even if it already said **CRLF**. That fixes any lines that were different.
4. Upload it again, and use the new signed copy.

If you upload several scripts at once, the **Scripts** page names the ones this applies to.

## If you're signing a module

A module is usually several files, and Windows checks each one. With `AllSigned` on, PowerShell won't load a module until **every** one of these is signed:

| File | What it's for | Who approves it |
|---|---|---|
| `.psm1` and `.ps1` | The module's code | The checks, or a reviewer if anything's risky |
| `.psd1` | Its list of contents | The same. A reviewer reads it if it loads anything besides its own code |
| `.ps1xml` | How its results look, and extra properties | Always a reviewer, because it can have code in it that runs when people use the module |

**A catalogue file (`.cat`) isn't checked, listed or signed.** It holds the fingerprints of the module's files, and signing changes every one of them. So if your module has one, delete it, or make a new one from the signed copies with `New-FileCatalog`. Brigalow can't sign catalogues.

**Leave out what you don't ship,** such as Pester tests. They nearly always need a reviewer, because Brigalow can't tell what `Describe` and `It` will run.

**When you release a new version,** open the folder's page and use **Send this folder again**. Only what changed is checked. If you start a new folder instead, every file is checked again, and a `.ps1xml` needs approving again. Old copies on servers still say `Valid`, so use guide 5 of the *Administrator Guide*, *Find out which files are current*, to find them.

If you miss a `.ps1xml` file, PowerShell says it "is not digitally signed", and none of the module's commands work. Send the whole folder (guide 12), and none get left behind.

## Use the signed copy

![A signed script, ready to download](images/signed.png)

1. When the status is **Signed**, choose **Download signed script**.
2. If Microsoft Edge says it "could harm your device", check the name, then choose **Keep**. Edge says this about every script, signed or not.

   ![Edge asks before it keeps a script](../proof/downloads-and-changes/edge-keep-script.png){.part width=7cm}

3. Share and run only the downloaded copy.
4. Keep your original somewhere separate. You'll need it to make changes.

::: warning
If the page says **Download it before**, Brigalow deletes its copy after that date. If it says **Stops working**, get a new copy before that date by uploading your original again.

Never edit the signed copy, or save it from an editor. Even one extra space breaks the signature. Change your original and upload it again.
:::

If you've lost your original, open the script's page and choose **Download the original**. It's saved with `.txt` on the end so it can't run by accident. Take that off the name before you use it.

If you find out that a signed file shouldn't be used, open its page and choose **Stop this file**. Nobody can download it after that, and you can't undo it. Tell your IT security team if anyone already has a copy.

## From Visual Studio Code

Press **Ctrl+Shift+B** while you're writing a script, and Brigalow checks it. What it finds is underlined on the line itself.

![A warning on the line that restarts a service, and in the list below](../proof/vs-code/needs-review.png)

**Set it up once.** In Brigalow, choose **Help**, then **Get a script signed from Visual Studio Code**. It has six steps, and a task to paste that already has your organisation's details. If you can't see that guide, ask your administrator to turn on sign-in from the Azure CLI.

**Then, for each script:**

1. Open it and press **Ctrl+Shift+B**. It takes about a minute.
2. If it's signed, use the copy in the folder called **Signed**, next to your script. Keep changing your own.
3. If something is underlined, press **Ctrl+Shift+M** to list everything.

| Mark | What it means | What to do |
|---|---|---|
| Red | Brigalow won't sign the script while this is in it, or a reviewer said no | Fix it, then press **Ctrl+Shift+B** again. If the checks blocked it, the message says how |
| Yellow | A reviewer has to read the script because of this | Wait for them, or change it if you don't need it. Once they've approved it, press **Ctrl+Shift+B** again to get the signed copy |
| Blue | It's worth knowing | Usually nothing |

A mark on the first line can be about the whole script.

![Red and yellow marks on a script that downloads code and runs it](../proof/vs-code/blocked.png)

If you use Git, add `Signed/` to your `.gitignore` file.

## Look after what's been signed

**Every signed file has an owner, and at first that's you, if you sent it.** Its page says so, under **Who looks after it**. You're the one who hears if it's stopped, turns up on a threat list or needs a reviewer.

If you change jobs, ask an administrator to hand your files to somebody else. They don't have to be sent again. Who uploaded and who approved each one stays on record.

**Your organisation may ask you now and then whether a file is still needed.** It's off unless an administrator turns it on. Each file's page then has a date, **Look at it again by**. Two weeks before, you get an email, and the **Overview** says how many are waiting for you.

![A file that its owner is asked about](images/still-needed.png)

1. Open the file from the email or the **Overview**. To see all of yours, open **Signed files**, choose **Filter** and type `me` under **Owner**.
2. Find out whether anybody still uses it. If you don't know, ask the team it was made for.
3. **If it's needed,** say who uses it and what for, and choose **Still needed**. The next period starts that day. Auditors can read your answer.
4. **If it isn't,** choose **Stop it** and say why. Nobody can download it after that, Brigalow won't sign the same file again, and you can't undo it. **Copies already on computers still run,** so tell your IT security team.

| You may wonder | |
|---|---|
| What if I do nothing? | The file can still be used. Nothing is stopped by itself. It's listed as **Overdue**, where administrators and auditors see it. You don't get a third email |
| Can I answer for all of them at once? | No. One click for hundreds of files wouldn't be a review |
| Why am I asked about one file and not its older version? | You're only asked about the newest one that can be used. If the same file was sent more than once, it's the last time |
| The file isn't mine | Ask an administrator to hand it to the right person |
| It says that my answer wasn't saved | Somebody answered, stopped the file or handed it over while you had the page open. Go back to see how it is now |
| It says that you can’t stop this one | Ask an administrator. They can stop any file |

## What's recorded

The audit log keeps your name, the script's name, the ticket number, the result and each download. Brigalow also keeps the script itself, so reviewers and auditors can see exactly what was signed.

# Understand the result

## Every status

| Status | What it means | What to do |
|---|---|---|
| **Checking** | The malware scan, code check and sandbox are running | Nothing. It usually takes a few minutes |
| **Signing** | It passed, and the signature is being made | Nothing. It usually takes a few seconds. If a service that Brigalow needs is away, the page says **Waiting to sign**. Brigalow keeps trying for 24 hours, and nobody has to approve the file again |
| **Needs review** | It could change something, or it's an Office file, program or installer. A person has to decide | If you uploaded it, nothing |
| **Signed** | It passed every check, or a reviewer approved it | Download the signed copy and use that one |
| **Rejected** | A reviewer said no, and gave a reason | Make the change they asked for and upload it again |
| **Withdrawn** | Whoever uploaded it took it back before it was signed | Nothing. If you still need it signed, upload it again |
| **Blocked** | The checks found something Brigalow never signs | Fix it, or ask whoever made it to, and upload it again. Nobody can override a block |
| **Not reviewed** | Nobody decided in time | Upload it again and let a reviewer know |
| **Couldn't finish** | Something went wrong with Brigalow, not your file | Follow the advice on the file's page |
| **Needs a reviewer** | It's signed, but nobody read it first. The rules have changed since, so someone should | If you uploaded it, nothing |
| **Now blocked** | It was signed, but something harmful was found later, or someone stopped it | Don't use it. Tell your IT security team if anyone has a copy |

## What the checks look at

| Check | What it does |
|---|---|
| **Malware scan** | Compares the file with known malware, using ClamAV |
| **Code check** | Reads the code without running it, and looks for commands that could change something or hide something |
| **Threat lists** | Compares the file, and every domain, address and link in it, with lists of what attackers use. Your organisation chooses the lists |
| **Sandbox** | Runs the script in a sealed computer with no network, and records which programs it starts, which files it touches and what it tries to connect to. Data files (`.psd1`) are read but not run |

The sandbox can't run macros or Windows programs, so a person always decides on those. They get the first three checks:

- **Office files.** The code check reads the macros and forms, and only the addresses in those are compared.
- **Programs and installers.** The code check reads what the file says about itself, and what an installer would run and change. It can't read everything a program does.

Each finding has an effect:

| Effect | What it means |
|---|---|
| **Note** | Worth knowing. It doesn't change the result |
| **Caution** | It might be fine, but a reviewer has to look |
| **Stops signing** | The file is blocked until this is taken out |

## Were any signs of an attack found?

Once a file has been checked, its page answers this directly. An *indicator of compromise* is something known to belong to an attack: a harmful file, or an address attackers use.

![Nothing found. The page lists what was compared](images/indicators-none.png)

| The page says | What it means |
|---|---|
| **No known indicators of compromise found** | The malware scan, the file and every address in it were compared, and nothing matched |
| **Indicators of compromise found** | Something matched. The page says what, and on which list |
| **No malware found, but addresses weren't compared** | The malware scan was clean, but there was no list of addresses to compare with |

If nothing was found, choose that line to open the details. They list each address the file mentions, and anything a script tried to connect to in the sandbox.

Nothing found means nothing matched what's known today. It isn't a promise that the file is safe.

## What the numbers beside a finding mean

A number such as **T1059.001 PowerShell** is a technique from MITRE ATT&CK, a public list of how attackers work. Choose it to read more. Ordinary files use many of the same techniques, so a number on its own doesn't mean something is wrong.

## What gets signed straight away

Your organisation may have a person read every script. If so, the page says that while it waits, and the rest of this section doesn't apply.

Scripts that only read files, calculate or print, in ways Brigalow recognises. These always need a reviewer:

- changing, creating or deleting files, settings, services or users
- using the network or other computers, even just to read a file from a share such as `\\files\scripts`
- starting programs, or using .NET beyond simple things like text, dates and lists
- changing a property of something the script looked up, such as a file
- reading event logs or Windows system details, with commands such as `Get-WinEvent` and `Get-CimInstance`
- commands the sandbox doesn't have, such as `Get-ADUser`. Your organisation may have chosen to trust common ones that only read. Brigalow's **Help** says which applies to you
- anything that isn't plain to read, such as a path the script works out as it runs, a class, or a command it finds with `Get-Command`
- handling passwords. `Get-Credential` is safer than writing one in the script, but it still needs a reviewer
- a password, key or token written in the script, even in a comment
- the same file as an older version, when a newer one has been signed since. Signing it would bring the old one back
- all the code of a file that someone stopped after it was signed, even with changes around it
- a new version of a script or module that an approved script uses, however small the change is
- a name in the code with a letter that only looks like an ordinary one, or, anywhere in the file, a character nobody can see or a space that isn't an ordinary one. Text in quotes and comments can be in any language
- calling a function of your own that has no dash in its name

So does every Office file, program and installer, whatever the checks find.

Needing a review isn't a mark against your script. The usual sandbox runs Linux, so it can't try most Windows commands. A person has to look at those, unless your organisation has a Windows sandbox too.

A few habits help a harmless script get through on its own:

- **Write options in full.** Use `-Recurse`, not `-rec`.
- **Put a dash in the names of your own functions,** such as `Get-Total`.
- **Start each path with something plain:** a folder such as `C:\Logs`, a parameter, or `$PSScriptRoot`.
- **Save the file as "UTF-8 with BOM"** if it has a long dash, a curly quote or an accented letter in it. Without the BOM, Windows PowerShell 5.1 can read those as something else, and the script may break.

## While you wait for a reviewer

![Your own script, waiting for a reviewer](images/own.png)

**Waiting for** names the people who can approve it. If anyone with the Approver role can, whoever signed in last is first. **Decide by** says when the request closes. You can't approve your own upload, even if you're an approver.

**You can leave the page open.** It asks for news every half minute at first, and then every two minutes or so. Once somebody decides, the page changes by itself. A tab you aren't looking at catches up when you go back to it. A folder's page does the same.

- **If you're typing, or a box is open, the page doesn't change.** A box in the corner says **There's news about this file**. Choose **Show what's new** when you're ready. What you typed on that page is gone after that.
- **Waiting doesn't count as using the page.** It still locks, and you're still signed out after an hour.
- **If it says that the page has stopped updating,** you've been signed out or your access has changed. Choose the button in that box.

## If you find a mistake while it waits

You can take your own request back, so nobody spends time reading the wrong version.

1. Open the file and choose **Withdraw this script** under **Found a mistake?** For another kind of file, the button names that kind.

   ![The button on your own waiting script](images/withdraw.png)

2. Say what's wrong, if it helps the reviewers. They can see it, and it's kept in the audit log.
3. Choose **Withdraw this script** again. It's off everyone's list straight away.
4. Fix your original file, then choose **Upload again**.

![A script its author withdrew](images/withdrawn.png)

- **Only you can withdraw your files.** Approvers reject instead, and have to say why.
- **You can do it until the last approval comes,** even if someone has approved it already. After that, the page says it's too late. If the signed copy shouldn't be used, choose **Stop this file** on its page.
- **You can't undo it.** To have the file signed after all, upload it again.
- **Nothing is hidden.** The file, any approval it had, your reason and the time all stay on its page and in the audit log. The file is deleted when other unsigned files are.
- **In a folder, it isn't sent again** unless you change it. The folder shows it as **Withdrawn**. For `Send-ForSigning.ps1` it counts as rejected, with a note that says you withdrew it.
- **There's no button while it's being checked.** Wait for the checks to finish. If it's harmless, it may be signed before you can do anything. Then just don't use the copy.
- **A file sent by a build pipeline, or with an API token, can't be withdrawn.** Ask an approver to reject it.

## If it's urgent, or the middle of the night

1. Upload it now, with the incident number under **Ticket or change number**. The checks take a few minutes, and nobody can start reading until they've finished.
2. Open its page and call the people under **Waiting for**, from the top. An email may not wake anyone.
3. They have to sign in and read it themselves, on any computer that can reach Brigalow. Stay on the phone to answer questions.
4. **If it needs two approvals and you can only reach one person,** they can approve it now, and it waits for the second. An administrator can also give someone suitable the **Approver** role on their **Users** page. That's allowed, it works as soon as they next sign in, and it's never quiet: every administrator gets an email, and it's in the audit log. **It doesn't help if your policy names its reviewers.** Then only those people can approve the file.
5. **If nobody can approve it,** it can't be signed tonight, and nothing in Brigalow changes that. Follow your organisation's emergency change process, and write down exactly what was done.

::: danger
**Don't go round it.** Turning off `AllSigned` lets every unsigned script run on that computer, not just yours. Don't ask someone to approve what they haven't read, and don't use a second account to approve your own. The audit log keeps who uploaded and who approved, for good.
:::

The next working day, upload the script if you didn't, so there's a signed copy for next time. If someone was given a role for the night, take it away again.

## If only the author can answer, and they're away

A reviewer has a question, the script is urgent, and its author is on leave. Brigalow has no messages of its own, and nobody else can answer in the author's place.

**If you're the reviewer:**

1. Write to or call the author. Their address is on the script's page, under **Uploaded**. The request goes on waiting until the time under **Decide by**.
2. If you can't reach them, ask their team who else knows the script. **Don't approve it because it's urgent.** If nobody can explain a line, that's a reason to say no.
3. Ask that person to upload the script themselves, from their own copy, with the same ticket number. Then they answer for it, and the audit log says so. They can take out the part that nobody can explain.
4. Read theirs and decide. If it's the same file, the page says that somebody else has sent it too.
5. Reject the first one, and say why, such as "Not needed any more. INC-9001 was dealt with while you were away. Ask your team for the signed copy". The author reads that when they're back, and it's off everyone's list.

**If you're the colleague:** you can't open the author's upload, because people who only upload see their own files. Get the script from where your team keeps it, such as Git. If the only copy is in Brigalow, a reviewer can choose **Download the original** and give it to you.

**If you're going on leave** while something waits, tell your team what it's for. If nobody needs it before you're back, choose **Withdraw this script**, so no reviewer spends time on it. A request that nobody decides in time closes by itself, and you upload the script again.

**If a build sent it,** ask whoever changed the script last. The build's repository knows who that was. Brigalow doesn't.

# Fix a script that wasn't signed

For an Office file, see guide 7. For a program or installer, see guide 9.

![Fixing a script that wasn't signed](diagrams/guide-fix.png)

## Find out why

1. Open **Scripts** and choose the script.
2. Read the red box at the top. It says why, who decided, when, and **What to do next**. If the checks blocked a script, each reason has **To fix it** below it.
3. Choose a line number to jump to that line.
4. Fix your **original** file on your computer. You can't edit a script in Brigalow.
5. Choose **Upload again** and upload the fixed file. It's checked from the start.

## If it was blocked

![A blocked script. The page names the line that caused it](images/blocked.png)

| The page says | How to fix it |
|---|---|
| PowerShell can't read this line | There's a typing mistake. Open the script in Visual Studio Code or PowerShell ISE, which underline it in red |
| Downloads code and runs it | Download that code yourself, read it, put it in your script and upload the result |
| Decodes hidden text and runs it | Replace the encoded text with the ordinary commands it stands for |
| Starts PowerShell with a hidden, encoded command | Write the command in plain text instead of using `-EncodedCommand` |
| Runs a tool which is often misused to load malware | Use a PowerShell command instead of `certutil`, `bitsadmin`, `mshta` and similar. For example, use `Get-FileHash` instead of `certutil` |
| Changes Microsoft Defender settings | Take it out. Ask your IT team to change those settings centrally |
| Refers to password-stealing tools | Take the name out, even if it's only in a comment |
| Tries to switch off antivirus script scanning | Take it out. If you didn't write that part, don't run the script, and tell your IT security team |
| Clears or removes event logs | Take it out |
| Loads a program straight from memory, or injects code | Take it out, or ask your IT team for another way to do the job |
| This file matches known malware, or is on a threat list | Don't run it or upload it again. Tell your IT security team now |
| This same file was signed before, and then someone stopped it | Read the reason they gave on the file's page. If there isn't one, ask an administrator. Fix what's wrong, then upload the changed file. Brigalow won't sign the old one again |
| Mentions an address which is on a threat list | Don't open the address. If you didn't write that part, don't run the script, and tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the script again |

## If it's harmless and was blocked all the same

The rules go by what the code says, so they sometimes stop something innocent, such as a script that looks for a tool attackers use. **Nobody can let one through,** not even an administrator. An address on a threat list is different: your security team can have it left out.

1. Do what **To fix it** says, even if it feels unnecessary. Writing it another way usually takes a minute.
2. If there's no other way to write it, ask your administrator or IT service desk. Give them a link to the file's page. They can read it, and may know another way to do the job.
3. If the rule is wrong for everyone, whoever runs Brigalow can report it to its developers. The change comes with a new version.

Don't split up words or hide them to get past the check. That's what attackers do, so it's stopped too, and a reviewer will ask why.

## If it has a password or key in it

The page says **Looks like it has a password or key written in it**, and which line it's on. A reviewer has to look, because everyone who can open the script can read it.

If it's a real one, don't wait for the reviewer:

1. **Change that password or key now,** wherever it's used. Taking it out of the script isn't enough, because Brigalow keeps the file you uploaded.
2. Have the script ask for it with `Get-Credential`, or get it from a vault your organisation uses.
3. Open the old one and choose **Withdraw this script**, so nobody else has to open it. Then upload the new version.

Brigalow looks for names such as `Password` and `ApiKey`, logins in database connections, and keys with a well-known format. It can miss others.

## If a reviewer rejected it

**If the page says that it was a mistake,** the reviewer has taken it back, and says why. Upload your script again as it is, and a reviewer decides again.

![A rejected script, with the reviewer's reason, name and time](images/rejected.png)

1. Read the reason beside **Why**.
2. If it isn't clear, contact the reviewer. Their name and sign-in are beside **Rejected by**.
3. Make the change and choose **Upload again**.

## If the upload wasn't accepted

**Brigalow isn't available.** This is usually over in a minute. If you'd just sent something, it may not have been saved, so look under **Scripts** before you send it again. If you were signing out, you may still be signed in, so try again.

**It's already signed.** Upload your original instead. If you only have the signed copy, delete everything from `# SIG # Begin signature block` to the end, then upload that. For a whole folder, `Send-ForSigning.ps1 -RemoveSignatures` does it for you, without changing your files. Don't do either to a supplier's scripts: ask your IT team to trust the supplier instead.

**Save it as UTF-8 with BOM.** In Visual Studio Code:

1. Choose **UTF-8** at the bottom right.
2. Choose **Save with Encoding**.
3. Choose **UTF-8 with BOM**.

In Notepad, choose **File**, **Save as**, then **UTF-8 with BOM** beside **Encoding**.

**Rename the file.** Use only letters, numbers, spaces, dots, dashes, underscores and brackets, and at most 200 of them.

**This isn't a script, whatever its name says.** It's a document, a program or a compressed file that somebody renamed to `.ps1`. Open it with what made it, and upload the script itself.

**You aren't allowed to upload that type of file.** Your administrator chooses which types each person can upload. Ask them if you need another.

**Signing Office macros, or programs and installers, isn't turned on.** Ask your administrator.

## If it's waiting to sign

![It's approved, and it's signed by itself once the service is back](images/waiting-service.png)

The file has passed or been approved, and a service that Brigalow needs is away. You don't have to do anything, and nobody has to approve it again. Brigalow keeps trying for 24 hours. If the service is still away then, the page says **Couldn't finish**.

**If it shouldn't be signed after all,** open its page and choose **Stop this file**, then say why. Whoever uploaded it can do that, and so can a reviewer or an administrator. It works until the moment it's signed.

## If it couldn't finish

![The checks couldn't finish. This is a fault with Brigalow, not the script](images/failed.png)

Read what the page says went wrong, then:

- **The signing certificate has expired, or a signing key is off:** tell your administrator. Uploading it again won't help until that's fixed.
- **What was waiting to be signed no longer matched what was uploaded and approved:** tell your administrator straight away. Someone may have changed Brigalow's records.
- **Anything else:** upload it again. If it happens twice, tell your administrator, with the script's name and the time.

# Review someone else's script

## Who this is for

Anyone with the **Approver** role. If yours is in one project, you review that project's files. You're the last person to look before your organisation puts its name on this script, so take the time you need.

For a Word, Excel or PowerPoint file, read guide 8 as well. For a program or installer, read guide 10.

![Reviewing a script](diagrams/guide-review.png)

## Open a script to review

1. Choose **Approvals**. The orange number is how many are waiting for you.
2. Under **Waiting for you**, choose a file. The most urgent is first, and **Review the next file** opens it.
   - **Changed since it was last signed** means there's an earlier signed version, and the file's page shows what's different.
   - **Changed since it was rejected** means a reviewer said no to the last one. Its page says why.
   - **A build sent this** means Brigalow doesn't know who wrote it. If you wrote it, or changed it last, ask somebody else to decide.

     ![When a build sent the script](images/from-a-build.png){.part}
   - **API token made by** someone means a script or a build system sent it, using a token that person made. They can't approve it. Brigalow can't tell who used the token. If you did, or you wrote or changed the file, ask somebody else to decide.

     ![When it came through an API token](images/from-a-token.png){.part}

![The Approvals page](images/approvals.png)

## If a build sent the file

The file's page has **Where it came from**: the repository, the branch or tag, the commit, the environment, the workflow or pipeline, and the run. The build system vouches for these, and Brigalow checked its signature, so the sender can't make them up. The commit and the run are also beside the buttons, except on a phone.

![Where a file from a build came from](images/build-origin.png){.part}

1. Check that the repository, the branch and the environment are the ones you expect.
2. Choose the commit to see who changed what, and who approved it there. You need your own access to that repository. There's a link for GitHub.com, for GitLab, and for code kept in Azure DevOps. For anything else, search for the commit yourself.
3. Read the file here too. **These facts are about the build, not about what's in the file.** A build can change a file, or make one that isn't in the commit.

| If you see | What it means |
|---|---|
| **Not known** | The build system didn't say, or Brigalow didn't keep it yet when the file came. Azure DevOps never says which environment it was. Ask the team if it matters |
| *Brigalow doesn't know which one* | A build sent it, and nothing was kept about which. Treat it like a file from somebody you have to ask |
| *not protected* after the branch | People may be able to change that branch without anybody's approval. Ask your administrator if it should be trusted |
| No **Where it came from** at all | A person or an API token sent it. A repository or commit in a ticket number or a description is only what somebody typed |

- **The names of the workflow and the environment** are whatever the team called them. An environment called *production* doesn't prove that anybody approved it.
- **If the same file comes from two builds,** each has its own page with its own commit. Once it's signed, later builds of the same pipeline collect that copy and send nothing, so the page goes on naming the build that sent it.
- **For a folder,** the page also says if every file in it came from the same build. Then you only have to check the commit once. If it doesn't say so, check each file's.

## If a build sent only a fingerprint

Some requests come from a build system that sends only a file's fingerprint. Brigalow doesn't have the file, so you can't see inside it, and the checks haven't looked at it.

1. Look at **Where it came from**. Check that the repository, branch and environment are the ones you expect. Brigalow checked these, so the sender can't make them up.
2. Don't rely on **What the sender says**. Nobody has checked it.
3. Ask the person releasing it what's in it, and whether they're expecting it.

![A file from a build system. It shows where the file came from, and what nobody has checked](images/build-request.png)

## Read the script

![A script waiting for a decision](images/review.png)

1. Look at **What the checks found**. Choose a line number to jump to that line.
2. If there's **What it ran on Windows**, look at that too. It lists each command with what it was really given, which helps when a script hides something. It can't show everything, and a script can add made-up lines to it, so don't stop there.
3. Read all of **Source**. Don't stop at the lines that were flagged.
4. If it's very long, it's split into pages. The bar at the bottom tells you if you've only seen part of it.
5. For a very long script, choose **Download the original** and read it in an editor. It's saved as a text file, so it can't run by accident.

Then ask yourself:

- Do I understand what every line does?
- Is this the right person to be asking for it?
- Would I be comfortable with it running on every computer that trusts our signature?

If the answer to any of these is no, reject it or talk to the author first.

## If an earlier version was signed

Brigalow compares the new script with the last version that was signed. The two need to have the same name. If both came in folders, they also need to have been in the same place.

![What changed, and which finding is new](images/review-changes.png)

- **What changed since it was last signed** shows every line that was added or removed. The part of a line that's different is underlined, even if it's only a space or a letter that looks the same.
- **Nobody has read that version** means it was signed automatically. Read the whole script, not only what changed.
- **This exact file was approved before** means nothing in it has changed since a reviewer approved it. Brigalow can still tell after it's deleted its copy. Check that it's still needed, and that you still agree.
- If Brigalow has **deleted its copy** of the last version and this file is different, it can't show what changed. Read it as new.
- **New** beside a finding means the last version didn't have it. Read the other findings too, because the code they're about may have changed.
- **The page compares it with the last version that was signed.** If somebody tidied up the whole file, it says how many lines differ only in the spaces at their start or end, and shows the others. In PowerShell, spaces like that only matter inside text that goes over several lines.
- **The same uploader has since sent another file with this name** means this one may be out of date. Read the newer one too, before you decide. If it replaces this one, reject this one and say so. Files that came in two different folders have to have been in the same place.
- **A reviewer rejected an earlier version** says who and why. Check that it's been fixed. If it hasn't, reject this one too.

![A file that's exactly the same as one approved before](images/review-same.png)

![An earlier version was rejected, and why](images/review-refused.png)

::: warning
**A small change can use something that was already there.** A new line that deletes `$folder` looks harmless until you see what `$folder` is. The whole script is always further down the page.
:::

For an Office file, only the code and forms are compared. Cells, text and pictures aren't.

## What to look for

| Look for | Why it matters | Ask |
|---|---|---|
| Names of servers, or `*` | It may touch more than the author meant | Which computers should this run on? |
| Deleting or overwriting | It may not be reversible | What's the backup? Does it list what it will delete first? |
| Another file that it runs or loads. The page says **It isn't part of this one** | You're approving only this file. Whoever can change the other one decides what runs | Have you read the other file too? **Signed doesn't mean read:** if the checks found nothing risky, nobody did. `AllSigned` checks scripts and modules, but not `.exe`, `.cmd`, `.dll` or text files. Who can change that folder? |
| Web addresses | What's there can change after you approve | Can the content go in the script instead? |
| Passwords or keys. Brigalow points out ones it recognises | Everyone who can read the script can read them. If one is real, reject the script | Has it been changed? Can it use a managed identity or a vault instead? |
| Services stopping or restarting | People may be using them | When will it run? |
| Text you can't read | It may be hiding something | What does this part do, in plain words? |
| A name with a look-alike letter, or a character nobody can see | Two names can look the same and be different things | Why isn't this an ordinary letter? |
| Something the ticket doesn't mention | It may have been slipped in | Why is this here? |

## If it uses another script or module

A script can be harmless in every line you see, and still do what another file says. `Remove-Item (Get-OldFolder)` deletes whatever `Get-OldFolder` names, and that function may be in a module beside it. A module that only names a folder has nothing risky in it, so Brigalow signs it with nobody reading it.

**When you review the script,** the box **It uses files that nobody has read** names the signed files that only the checks have looked at. Open each one and read it before you approve. If one is wrong, choose **Stop this file** on its page. If another one is signed while you're reading, your approval isn't saved, and the page asks you to look at that one first.

![Two files that this script uses, and nobody has read](images/never-read.png){.part}

**When one of those files changes later,** it comes to a reviewer, even if nothing in it is risky. The box **Scripts that need approval use a file with this name** links to them. Ask what each one does with the new version, not only whether the file looks harmless.

![A script that was approved uses a file with this name](images/loaded-by.png){.part}

- **You're asked once for each version.** After you approve one, exactly the same file doesn't come back to you.
- **It looks for the file's name in the approved scripts of the same project,** and follows a module's manifest. So another team's `Common.ps1` can come to you as well, and so can a file that's only mentioned in a comment. Names that say what they're for, such as `Payroll-Common.ps1`, avoid most of that.
- **It can't see a name that isn't written in the script,** such as `. $file` in a loop over a folder, or one that's put together from parts. Treat a script like that as if everything in the folder were part of it. **PowerShell also finds installed modules by itself,** with no `Import-Module` in the script. Ask for that line, and then Brigalow can see the name.
- **Once Brigalow has deleted its copy of an approved script,** it only goes by what the checks noted. That has the scripts and modules it loads, but not settings files (`.psd1`) that it reads. For a module that only a manifest names, it needs its copy of the manifest too.
- **A signature doesn't cover a file's name.** Someone who can change files where the script runs could rename another signed file, or put back an older one. So limit who can change that folder. For a script that deletes or overwrites, ask for the other file's code to go in the script itself.

## If it's an older version, or like one that was stopped

The checks tell you about these, because the code alone doesn't look wrong.

- **This is exactly a version that was signed before, and a newer one has been signed since.** Someone may be putting back a version with a known problem, or going back to one that worked. Ask which, and what was wrong with the newer one. **What changed since it was last signed** compares the two. Approve it only if you'd want the old version back.
- **Has all the code of a file that someone stopped after it was signed.** The box **Someone stopped a file with this code** has the reason they gave, and links to that file. Approve it only if what was wrong has gone. Whoever sent it can't see the box, because it may not be their file. The box also shows if the other file was stopped while this one was already waiting.

You're asked about each exact file once. After you approve one, sending the same file again doesn't come back to you, unless something newer has been signed or stopped since.

![A file with all the code of one that was stopped](images/like-stopped.png)

These only look for the same code. **Someone who rewrites a harmful line won't set them off,** so read the script as usual.

## If a name has a look-alike letter

Some letters from other alphabets look exactly like ours. A script can use one to have two variables that both look like `$path`, and use the one you don't expect. **What the checks found** says:

> A name uses a character that can look like an ordinary letter, digit or dash: p<U+0430>th

The part in angle brackets is the odd character's code. Here, it's standing in for the `a` in `path`. The line number is the first place that name is used, and there can be more. **Source** shows the character as it is, so it looks ordinary there.

1. Go to that line, and look for the same name further down. To be sure which is which, download the original and search it for the name, typed with ordinary letters. Turn on **Match case**, so the search skips the odd ones.
2. Ask the author how it got there. Copying from a web page or a chat can do it by accident.
3. Reject the script, and ask for the name to be typed again with ordinary letters. Accents, such as é, are fine.
4. If they can't explain it, tell your security team.

Characters nobody can see, and spaces that aren't ordinary ones, are marked in **Source** and in what the checks found. Each is shown by its code, such as `⟨U+200B⟩`. One may be an accident, often from a web page or a document. **A long row of them can be a hidden message** that other code reads, in text that would otherwise look empty. Ask what it's for, and reject the script if nobody can say.

**To take one out of your own script:**

1. On the script's page, read what the checks found. It names the character and its first line, such as *Has a character nobody can see: U+200B, a zero-width space*, on line 12.
2. Open your original in Visual Studio Code, and press **Ctrl+H**.
3. Turn on **Use Regular Expression**, the button that looks like `.*`. In **Find**, type a backslash, then `u`, then the code after `U+`: `\u200B`. If the code has five characters, put it in braces: `\u{E0100}`.
4. For a space that isn't ordinary, type an ordinary space in **Replace**. For anything else, leave **Replace** empty.
5. Choose **Replace All**, save the file and upload it again. If nothing else needed a reviewer, it's signed straight away.

Some languages need these characters. Persian and several Indian languages use a joiner inside words, and so do some emoji. Those scripts are fine, but a reviewer reads them first. Arabic, Hebrew and Hindi text that doesn't use one is signed as usual.

![The last line looks empty in most editors. Here, each hidden character is shown](images/hidden-text.png){.part}

Most emoji aren't marked. One that's made by joining others, such as a family, is, because the joiner can't be seen. Text in quotes and comments can be in any language, so only invisible characters are pointed out there. **Source** always shows code in the order PowerShell reads it, so Hebrew and Arabic run from left to right on this page.

## Approve a script

1. Choose **Approve this script** at the bottom of the screen.
2. It's signed in a few seconds, unless your organisation needs a second approval.

**How many people have to approve it can depend on the kind of file.** Your organisation may ask for two people for a program and one for a script. Each file's page says what that file needs, also in a folder with scripts and Office files.

**If it needs two approvals,** the page says how many it has and who gave them. When the last one comes, Brigalow checks that everyone who approved it earlier is still an approver. If it can't tell, that approval no longer counts, and the page says whose it was. The file waits for one more.

**If you're asked to approve the same file again,** your sign-in hadn't confirmed you for 12 hours when Brigalow checked again. It does that when the last approval comes, and before it signs a file that had to wait for a service. Read it again, and approve it if you still agree. If you've seen a problem since, reject it and say why.

**If you approved a file and then notice something wrong,** open it again. While it's waiting for someone else, it says **Changed your mind?** and you can still reject it. That stops it at once, whoever else has approved it. Once it's signed, choose **Stop this file** instead.

![You can reject a file you've already approved, until it's signed](images/changed-mind.png){.part}

**If somebody else may be reading it,** the page says who opened it and when. Where one approval is enough, that saves you both from reading the same file. **Review the next file** skips files that another reviewer opened in the last half hour, in a folder and on **Approvals**. The list on **Approvals** says who has a file open. It's only a hint: you can still decide, and Brigalow forgets it when it restarts.

![Another reviewer has this file open](images/opened-by.png){.part}

**If somebody else has sent the same file,** the page says so, and whether theirs has been signed since. That happens when a colleague steps in for somebody. Nothing in it is different, but each request needs its own decision. Approve this one if its author still needs a signed copy. If not, reject it and say that it isn't needed any more. If a build sent it and still needs it, approve it: a file that a reviewer rejected stays rejected for that build.

![The same file has been signed since, for a colleague](images/same-file.png){.part}

**If you've been away,** the ones that close soonest are at the top. The list shows the ticket or change number the uploader typed, so an incident number stands out. Those are their words, so check anything that sounds urgent. After each decision, the button at the top takes you on to what's left. Requests that were withdrawn, or that nobody decided in time, are gone from the list.

**If the list says *They've sent a newer one since*,** the same person has sent another file with that name. Open both before you decide. The newer one may replace it. **If the list says that it's signed already,** ask whether anybody still needs the older one. Signing that now would bring it back.

## Reject a script

1. Choose **Reject this script**.
2. Type your **Reason**. Say what's wrong and what would fix it.
3. Choose **Reject this script** again. Brigalow doesn't take a single word, such as "no". The author has only your reason to go by, and so does anyone who asks later why it took so long.

The author sees your reason, your name and the time. Everyone else who can open the script can too, so don't put anything private in it.

| Instead of | Write |
|---|---|
| "Too risky" | "It restarts the service on every server. Name the three it should run on" |
| "No" | "It deletes profiles without listing them first. Add a preview, then ask for confirmation" |

One rejection stops the request, even if someone else has approved it.

**You may see *Checking that you still have access* for a moment** after you choose a button. Brigalow asks your organisation's sign-in again if it hasn't in the last five minutes, then saves your decision. If it says nothing was saved, go back and try again in a few minutes.

**If you're signed out while you're reading,** your decision isn't saved. Sign in again, and Brigalow takes you back to the file. A reason you'd started typing is still there when you choose **Reject** again, as long as you use the same browser tab.

**If someone decides before you do,** a box in the corner says **There's news about this file** within a minute or two. Nothing else changes until you choose **Show what's new**. If you choose a button before that, it says **This was already decided**, who decided and what they said. Your choice isn't used. If they approved something you'd have rejected, open the file and choose **Stop this file**.

## If a signed file needs a reviewer

Brigalow checks signed files again each day. When its rules change, a script it signed by itself may be one that would now go to a person. It asks you to read those.

![A signed script that needs a reviewer](images/needs-a-reviewer.png)

1. Open **Scripts**, choose **Signed files**, then **Needs a reviewer**.
2. Open one and read all of it. **What we found** links to the line. You can't do this for your own.
3. If it's fine, choose **I've read it, and it's fine** at the bottom.
4. If it isn't, choose **Stop it** and say why. Whoever uploaded it sees your reason.
5. Tell your IT security team about one you stopped. Copies already on computers still run.

Nobody can download a file you've stopped, and you can't undo it. Brigalow won't sign the same file again either, so check that you have the right one.

## If you find something wrong later

You can stop a signed file even if you or someone else approved it. Open its page and choose **Stop this file** at the bottom. You need to be a reviewer, an administrator, or the person who uploaded it or looks after it now. Say why. Nobody can download it after that, and you can't undo it. It stops every signed copy of the same file, and Brigalow won't sign that file again. If Brigalow says **You can't stop this one**, nothing was stopped, not even your own copy. Somebody else may have exactly the same file, and it would be stopped for them too.

**If the file is harmful, tell an administrator straight away.** An approver in a team can't stop another team's copy. An administrator has to, and that stops every copy.

Copies already on computers still run, so tell your IT security team as well.

## If you can't see the buttons

- It's your own script. The page says who can decide.
- The page says it **can't be signed**, because your organisation has turned off the key or its certificate has expired. It comes off your list by itself within a few minutes. Whoever sent it can send it again once there's a new key. **Don't reject it to clear your list,** because a build that sent it would take that as a no to the file itself.
- Your organisation has named particular reviewers, and you aren't one of them.
- You sent the file for a project where you aren't an approver. Your role may be for another project.
- It was blocked. Nobody can approve a blocked script.
- You're a key custodian. Custodians can't approve anything.

## If you make a mistake

- **You approved it, and it's still waiting for someone else.** Open it again and reject it.
- **You rejected the wrong script.** Open it again, choose **It was a mistake** and say why, such as which script you meant. One word isn't enough, because the next reviewer goes by it. Only you can do that. The script isn't opened again: whoever sent it gets an email, and can upload it again unchanged. A build sends it again by itself the next time it runs. Then a reviewer has to decide, and that can be you. Your rejection, its reason and the correction all stay in the audit log.

  ![What you see on a script you rejected](images/mistake.png)

- **You approved the wrong script, and it's signed.** Open it and choose **Stop this file**, then tell your IT security team straight away. The signed copy keeps working wherever it's been saved.

If a file moves from your list to **Recently decided**, its author may have withdrawn it. It says so there and on its page, with their reason if they gave one. If you had it open and chose something, your choice isn't used, and the page tells you. You don't have to do anything.

# Run a signed script on Windows

![Running a signed script](diagrams/guide-windows.png)

## Check the signature

1. On the script's page in Brigalow, choose **Download signed script**.
2. In File Explorer, open the folder you saved it to. Type `powershell` in the address bar and press **Enter**.

   ![Type powershell where the folder's name was](../proof/group-policy/explorer-type-powershell.png)

3. Type this, with your script's name, and press **Enter**:

   ```powershell
   Get-AuthenticodeSignature ".\Your Script.ps1"
   ```

4. Look under **Status**.

   ![Windows says this script's signature is valid](../proof/group-policy/check-valid.png)

| Windows says | What it means | What to do |
|---|---|---|
| `Valid` | The signature is good | Run it |
| `HashMismatch` | Something changed after it was signed | Download it from Brigalow again. To change it, edit your original and upload that |
| `NotSigned` | This is the original, or a signed copy that was changed or saved again | Download the signed copy, and don't save it from an editor |
| `UnknownError` | Usually, this computer doesn't trust your organisation's certificate yet | Ask your IT team to set it up |
| `NotTrusted` | Your organisation has stopped trusting the certificate that signed it | Don't run it. Ask your IT team for a newly signed copy |

## Run the script

Type this, with your script's name, and press **Enter**:

```powershell
& ".\Your Script.ps1"
```

For a module, which ends in `.psm1`, use this instead:

```powershell
Import-Module ".\Your Module.psm1"
```

![A signed script, checked and then run](../proof/group-policy/check-and-run.png)

A signature doesn't give you any extra rights. If the script needs an administrator, one still has to run it.

If Windows asks whether to trust the publisher, check that the name is your organisation's before you agree. To run it this once, type **R** and press **Enter**. If you aren't sure, just press **Enter** to say no, and ask your IT team. Don't choose **A** or **V**, because they also change what happens next time.

![Windows asks about a publisher that this computer hasn't been told to trust](../proof/group-policy/publisher-question.png)

Our pictures of Windows show the test certificate we used, *Yuma IT Script Signing (test)*. You'll see your own organisation's name there.

If PowerShell 7.7 says "AuthorizationManager check failed", the script isn't the problem. Use Windows PowerShell or PowerShell 7.6.

::: danger
Don't change the setting yourself.

- **"Is not digitally signed":** this isn't the signed copy, or something saved it again. Download the signed copy and try that.
- **"Running scripts is disabled on this system":** the script isn't the problem. This computer doesn't run any scripts, so ask your IT team.

If it still won't run, send your IT team the whole message, the computer's name and what **Status** said. The *Administrator Guide*, guide 14, has the steps for them.
:::

![Windows refuses a script that changed after it was signed, and one that was never signed](../proof/group-policy/check-broken.png)

## What breaks a signature

- Editing the script, even one space
- Adding anything below the signature, even a blank line
- Saving it in Notepad or Visual Studio Code, if the script has Mac or Linux line endings. This happens even if you change nothing
- Copying the text into a new file, or sending it as text in an email or a chat. Send the file itself, in a `.zip`, or better, a link to its page in Brigalow
- Tools that change line endings or tidy up code
- Git, unless you set it up as shown below

Changing the file's name is fine.

![The same signed script, untouched and after saving it in two editors](../proof/downloads-and-changes/saved-in-editors.png)

Git can change the line endings in any script, whichever kind it has. Before you add signed scripts, put these lines in a file called `.gitattributes` in the repository:

```text
*.ps1 -text
*.psm1 -text
*.psd1 -text
*.ps1xml -text
```

# Get Office macros signed

## Who this is for

Anyone with the **Submitter** role who has a Word, Excel or PowerPoint file with macros.

Your organisation has to turn this on first. If the **Scripts** page doesn't mention Office files, ask your administrator.

![Getting Office macros signed](diagrams/guide-macros.png)

## What gets signed

![What happens to each part of your file](diagrams/macro-parts.png)

- **Brigalow signs the macros and any forms.** Changing either one removes the signature.
- **Nobody reads or signs the rest,** such as cells, text and pictures. The malware scan covers the whole file, but the signature isn't a promise that those parts are right or safe.
- **A person reads every macro before it's signed,** even if the automatic checks find nothing. Brigalow can't run a macro safely to see what it does.
- **The file's page lists what the code can do** in plain words, for you and the reviewer. Check that it's what you expect. If something surprises you, ask whoever wrote the macros before a reviewer does. Guide 8 explains each part.

## Before you start

- **Save it as a type that allows macros:**

  | Program | Files | Templates | Add-ins |
  |---|---|---|---|
  | Word | `.docm` | `.dotm` | |
  | Excel | `.xlsm` | `.xltm` | `.xlam` |
  | PowerPoint | `.pptm`, or `.ppsm` for a slide show | `.potm` | `.ppam` |

  Brigalow reads and signs a `.ppsm` file exactly like a `.pptm` file. We haven't opened a signed one in PowerPoint yet, so try yours before you share it.

- **Take off any password for opening the file.** Brigalow can't read it otherwise.
- **Take out passwords and private information,** from the code and from the rest of the file. Reviewers, auditors and administrators can read the code, and Brigalow keeps a copy of the whole file.
- **Move old Excel macros into VBA.** Some old workbooks have macros on special sheets, called Excel 4.0 macros. A signature doesn't cover those, so Brigalow won't accept the file.

## Upload it

1. Choose **Scripts** in the menu.

   ![The Scripts page when Office files are turned on](images/macro-scripts.png)

2. Drag your files onto the box, or choose them. Scripts and Office files can go in the same upload.
3. If your team uses tickets, type the number in **Ticket or change number (optional)**.
4. Choose **Check and sign**.
5. Open the file's page and wait for a reviewer. It names the people who can decide, and shows what they decided. If it needs more than one person, it says how many have approved it so far.

The limits are the same as for scripts: 20 MB for each file, and 20 files or 100 MB in one upload.

## If the file isn't accepted

| The page says | What to do |
|---|---|
| Brigalow can't sign macros in this type of file | In Office, choose **Save As** and pick the type the page names, such as `.xlsm` instead of `.xls` |
| Files of this type can't have macros, or there are no macros in this file | There's nothing to sign. Check that you chose the right file |
| This file has a password or is in an older format | Take off the password, save it as `.docm`, `.xlsm` or `.pptm`, and upload that |
| This file isn't the type its name says | Use **Save As** in Office to change the type. Renaming a file doesn't change it |
| This workbook has Excel 4.0 macros | Rewrite them in VBA and delete the macro sheets |
| The whole document has a digital signature | Remove that signature in Office, under **File** then **Info** |
| This file is too big to check | Take out large pictures or data, or move the macros into a smaller file |
| Brigalow can't read this file | Open it in Office, save it and upload the new copy |
| These macros were written with a language setting Brigalow can't read yet | Brigalow can't sign this file. Tell your administrator |
| Signing Office macros isn't turned on for this project | Ask your administrator |

## If it was blocked

![A blocked workbook. The page names the macro and line that caused it](images/macro-blocked.png)

Nobody can override a block. If you didn't write the macros, **don't open the file**. Ask the person who did, or tell your IT security team.

| The page says | How to fix it |
|---|---|
| Starts PowerShell with a hidden command | Put the PowerShell in its own script, get that signed, and start the signed script instead |
| Downloads something, saves it and starts a program | Ask your IT team to install what the macro needs, so it doesn't have to download it |
| Uses a tool which is often misused to load malware | Take out `mshta`, `certutil`, `rundll32` or whichever tool it names. Ask your IT team for another way to do the job |
| Changes Office's own macro security settings | Take it out. Only your IT team should change those |
| Uses Windows functions for putting code into memory | Take it out. If you didn't write that part, tell your IT security team |
| Refers to password-stealing tools | Take the name out, even if it's only in a message |
| This file matches known malware, or is on a threat list | Don't open it or upload it again. Tell your IT security team now |
| Mentions an address which is on a threat list | Don't open the address. If you didn't write that part, tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the file again |

If a reviewer rejected it, their reason is on the file's page. Make the change in your own copy, then upload it again.

## Use the signed file

![Signed macros, ready to download](images/macro-signed.png)

1. On the file's page, choose **Download signed file**.
2. **Clear the download mark before you share it.** Right-click your copy and choose **Properties**. Tick **Unblock**, then choose **OK**. Guide 9 has a picture.
3. Share and use only that copy.
4. Open it in an up-to-date version of Word, Excel or PowerPoint on Windows.

![A form in a signed workbook, open in Excel](../proof/windows-lab/excel-form.png)

Windows marks every file you download, and the mark goes with it to a shared folder. If you leave it, the file opens in Protected View for everyone. A form that shows as soon as the file opens can also give an error the first time.

To see who signed it, press **Alt+F11**, then choose **Tools** and **Digital Signature**.

If a signed file doesn't work, tell your IT team, and say which version of Office you have.

::: danger
If Office says macros are blocked or disabled, don't change the setting yourself. Download the signed copy again and try that. If it still won't run, ask your IT team.
:::

**Excel add-ins (`.xlam`) are different.** Excel blocks any add-in marked as coming from the internet, even a signed one. Ask your IT team how they give these out.

## Change the macros later

1. Change them in your own copy, not the signed one.
2. Upload your copy again. A reviewer reads the new version.

If you change a macro in the signed copy by mistake, Office warns you when you save it. Choose **Cancel save**.

![Excel says that saving will discard the signature](../proof/office-macros/excel-editing-macro.png){.part}

# Review Office macros

## Who this is for

Anyone with the **Approver** role. Guide 5 covers approving, rejecting and what to do about mistakes, and all of that works the same way here. This guide covers what's different.

::: warning
Brigalow can't run a macro to see what it does. **Your reading is the main check,** so take the time you need.
:::

## Read the macros

1. Open the file from **Approvals**.

   ![A workbook waiting for a decision](images/macro-review.png)

2. Read **What this code can do**. It's a short list in plain words, and the next section explains it. Choose a place, such as **Reports, line 7**, to jump to it.
3. Look at **What the checks found**. Start with anything that runs by itself, starts another program or uses the internet.
4. Look at **Macros in this file**. A *module* is a page of code that can hold several macros. Code can also be behind a workbook, a sheet, a slide, a document or a form.

   ![What the checks found, and every macro in the file](images/macro-findings.png)

5. Read all of **Code**. Line numbers start again for each module, sheet or form, and match the ones in Office's editor. Plain English text stored in a form is listed under it, because code can use it. Pictures in a form aren't shown.

   ![The code, with the decision at the bottom of the screen](images/macro-code.png)

6. Choose **Approve these macros** or **Reject these macros**.

If there's a lot of code, choose **Download the code** and read it in an editor. You get a text file, so nothing in it can run.

::: danger
Don't open the original file on your own computer to see what it does. Its macros haven't been approved, and some run as soon as the file opens.
:::

## What this code can do

This list is near the top of the file's page. Fixed rules read the code to make it. No AI is involved, and the code never runs. It decides nothing: every macro still needs a person, whatever the list says.

![What the code in a workbook can do](images/macro-words.png){.part}

| Part | What it means |
|---|---|
| **This list may be incomplete** | Only there if the code hides some of what it does, such as picking a program by a name that it works out as it runs. Look at these lines first, and ask the uploader about them |
| **It can** | The code has something that does this. It doesn't mean that it will, or that it does it every time |
| **The rules can't tell** | There's a sign of something, such as a web address in a message, or a call that could be one of several things. Look at the line to find out |
| **Not recognised, but still possible** | Things to look for yourself. The rules know the usual ways to do them, and didn't recognise any here. The code could still do them another way. If the code hides something, or uses something that the rules don't know, there's no list, and the page says why |
| **What this can't see** | The same for every file. It's what no rule can work out from the code alone |

Words in comments and messages don't count as doing something. If a comment or message mentions something that the rules look for, it can be under **The rules can't tell**.

### If you own the workbook and don't read VBA

Use the list to compare the file with what it's for:

1. Is there anything under **It can** that this workbook has no reason to do? A budget that sends email may be fine. A budget that starts other programs needs a good answer.
2. Is anything missing that you know it does? Then the rules didn't recognise it, and they may have missed more.
3. Does it say **This list may be incomplete**, or that the code uses something that the rules don't know? Ask the uploader to explain each line.

**Not recognised, but still possible** isn't a list of things that the file doesn't do. Don't use it to rule anything out.

**Don't approve a file from the list alone.** It doesn't know which files get deleted, who gets an email or what's in your cells. If you can't read the code, ask somebody who can to read all of it before you decide.

## What to look for

| Look for | Why it matters | Ask |
|---|---|---|
| Names such as `Workbook_Open`, `Document_Open` or `AutoExec` | It can run without anyone choosing it | Does it need to run by itself? |
| `Shell`, `WScript.Shell` or PowerShell | It can do anything the person using the file can do | Is the whole command written in the code? |
| A command, file name or web address taken from a cell | Cells aren't signed. Someone can change one after you approve, and the signature won't show it | Can it be written in the code instead? |
| Another file, template or workbook | Brigalow hasn't checked it | What is it, and who looks after it? |
| `Declare`, which calls Windows directly | It's powerful, and your organisation may block it | Is there an ordinary Office command for this? |
| Outlook, or sending email | It can send information out | Who does it write to, and what does it attach? |
| Deleting or overwriting files | It may not be reversible | Which files, and is there a backup? |
| Long unreadable text, or text spelled out one letter at a time | It may be hiding something | What does this say, in plain words? |
| Code that writes or changes macros | It's how macro viruses spread | Why does it need to? |

## Findings marked Note

These don't change the result, but some are worth a question.

| The page says | What it means |
|---|---|
| Somebody signed these macros before | Brigalow removes that signature and adds its own |
| Has ActiveX controls | The file has buttons or boxes that can run macros |
| Adds its own buttons to the ribbon | The file adds a tab or buttons to Office that run macros |
| Reads values from another workbook | Some cells link to another file |
| Connects to a database | Check which one, and what it reads or changes |

# Get a program or installer signed

## Who this is for

Anyone with the **Submitter** role who has a program (`.exe`), a library (`.dll` or `.ocx`) or an installer (`.msi`).

Your organisation has to turn this on first. If the **Scripts** page doesn't mention programs, ask your administrator.

![Getting a program or installer signed](diagrams/guide-programs.png)

## What gets signed

- **Brigalow signs the whole file.** Changing any part of it breaks the signature.
- **Signing an installer doesn't sign the files inside it.** If your team built the program too, get that signed first. Build the installer with the signed copy, then get the installer signed.
- **A person decides on every one,** even if the automatic checks find nothing. Nobody can read a finished program the way they can read a script, and Brigalow can't run one. So a signature isn't a promise that it's safe.
- **Windows doesn't insist on a signature by itself.** It runs unsigned programs too, unless your IT team stops them with App Control.

## Before you start

- **Check that it isn't already signed.** If the maker has signed it, you don't need Brigalow. Ask your IT team to trust that publisher instead.
- **Use the finished file,** up to 50 MB. Take it out of a `.zip` first.
- **Find out where it came from.** Reviewers rely on this, and Brigalow won't accept the file without it.
- **Take out any passwords.** People can find them in a finished program, and Brigalow keeps a copy of the whole file.

## Upload it

1. Choose **Scripts** in the menu.

   ![The upload form when programs and installers are turned on](images/program-upload.png)

2. Drag your files onto the box, or choose them. If they came from different places, upload them separately.
3. Fill in **Where did it come from?** Say who made it and where you got it.
4. If your team uses tickets, type the number in **Ticket or change number (optional)**.
5. Choose **Check and sign**.
6. Open the file's page and wait for a reviewer. It names the people who can decide, and shows what they decided. If it needs more than one person, it says how many have approved it so far.

| Instead of | Write |
|---|---|
| "From the supplier" | "Label Designer 4.2, from the maker's download page: https://example.com/downloads" |
| "We built it" | "Built by the Tools team from version 2.1: https://builds.example.gov.au/tools/482" |

One upload can have 20 files or 100 MB. If your file is bigger than 50 MB, ask your administrator. A build system can get it signed another way, but Brigalow doesn't check it then.

## If the file isn't accepted

| The page says | What to do |
|---|---|
| Say where this came from | Fill in **Where did it come from?** and upload it again |
| Someone has already signed this file | The page names them. Ask your IT team to trust that publisher |
| Brigalow can't sign a `.zip` file | Take out the programs and installers inside it, and upload those. It's the same for `.7z`, `.cab` and `.iso` |
| Brigalow can't sign `.msix` files yet | Ask the maker for an `.exe` or `.msi`. It's the same for `.appx` and `.msp` |
| Windows drivers need Microsoft's own signature | Ask the maker for a driver that Microsoft has signed |
| This is a patch or a transform, not a complete installer | Upload the complete installer |
| There's more in this installer than Brigalow can check | It has over 10,000 separate parts, or very long text used over and over. Almost no installer does. Have your build tool put its files in one cabinet, then build it again |
| This file isn't the type its name says | Rename it to match what it is, or build it again |
| Brigalow can't read this file | It may be damaged. Download it or build it again |
| Signing programs and installers isn't turned on for this project, or you aren't allowed to upload them | Ask your administrator |

## If it was blocked

![A blocked installer. The page names the command that caused it](images/program-blocked.png)

Nobody can override a block. **Don't run the file.**

- **If a supplier made it,** tell your IT security team. Then send the supplier the reason, and ask for a new version.
- **If your team built it,** make the change below and upload the new version.

| The page says | How to fix it |
|---|---|
| Starts PowerShell with a hidden command | Write the command in plain text, or put it in a script and get that signed |
| Downloads code and runs it | Put what it needs inside the installer |
| Uses a tool which is often misused to load malware | Use an ordinary part of your installer tool instead of `mshta`, `certutil` or whichever tool it names |
| Changes Microsoft Defender settings | Take it out. Only your IT team should change those |
| Makes Windows start a different program in place of another | Take it out. If you didn't build it, tell your IT security team |
| Refers to password-stealing tools | Take the name out, even if it's only in a message |
| This file matches known malware, or is on a threat list | Don't run it or upload it again. Tell your IT security team now |
| Mentions an address which is on a threat list | If you didn't build it, tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the file again |

If a reviewer rejected it, their reason is on the file's page.

## Use the signed copy

![A signed installer, ready to download](images/program-signed.png)

1. On the file's page, choose the orange download button, such as **Download signed installer**. If Microsoft Edge holds it back, see *If Edge holds the file back* below.
2. **Clear the download mark before you share it.** Right-click your copy and choose **Properties**. Tick **Unblock**, then choose **OK**.
3. To check the signature, open **Properties** again and choose **Digital Signatures**. Your organisation's name should be there.
4. Share and use only that copy.

![Clear the mark](../proof/windows-lab/clear-download-mark.png){width=7cm} ![Check the signature](../proof/windows-lab/digital-signatures.png){width=7cm}

The first picture shows **Unblock**, near the bottom. The second shows the signature.

Windows marks every file you download, and the mark goes with it to a shared folder. If you leave it, Windows 11 may stop the program, and Windows Server asks everyone whether they really want to run it. In PowerShell, `Unblock-File` clears it too.

When an administrator runs the signed installer, Windows shows your organisation's name and the name of the file.

![Windows names the publisher and the installer](../proof/windows-lab/installer-prompt.png)

## If Edge holds the file back

Edge may say the file "isn't commonly downloaded". It says this about programs few people use, even signed ones.

1. Point at the message, choose the three dots, then **Keep**.
2. Check that **Publisher** is your organisation. If it isn't, choose **Cancel** and ask your IT team.
3. Choose the arrow beside **Delete**, then **Keep anyway**.

![Edge names the publisher before you keep the file](../proof/downloads-and-changes/edge-program-keep-anyway.png){.part width=6cm}

## If Windows stops it or asks a question

| Windows says | What it usually means | What to do |
|---|---|---|
| Windows protected your PC | The file still has its download mark. Windows 11 can show this even when it's signed, such as for a program from a downloaded zip | Clear the mark on the shared copy, and don't tell people to choose **Run anyway** |
| Do you want to run this file? | The file still has its download mark, or Windows doesn't know the shared folder is on your own network | Clear the mark on the shared copy. If Windows still asks, tell your IT team |
| The publisher is unknown | It's the original, or this computer doesn't trust your organisation's certificate yet | Check that you're using the signed copy, then ask your IT team |
| Your organization used App Control for Business to block this app | It isn't signed, or it changed after it was signed | Download the signed copy again. If that's blocked too, ask your IT team |
| The system administrator has set policies to prevent this installation | The same, for an installer. You may see error 1625 | The same |

![Windows asks about a signed program that still has its download mark](../proof/windows-lab/program-asks-first-message.png){.part}

![App Control stops an unsigned program](../proof/windows-lab/app-control-stops-unsigned.png){.part}

The pictures and messages are from Windows Server 2025. On Windows 11, a file that still has its download mark shows this instead:

![Windows 11 stops a signed program that still has its download mark](../proof/windows-11/downloaded-program.png){.part width=9cm}

## When there's a new version

Upload the new version. A reviewer looks at it from the start, even if they approved the last one.

# Review a program or installer

## Who this is for

Anyone with the **Approver** role. Guide 5 covers approving, rejecting and what to do about mistakes, and all of that works the same way here. This guide covers what's different.

::: warning
Brigalow can't run a program, and the checks can't see everything it does. **Where it came from matters most,** so check that yourself.
:::

## Check it

1. Open the file from **Approvals**.

   ![An installer waiting for a decision](images/program-review.png)

2. Read what **The uploader says**, then check it yourself. Open the build, or ask the maker for the file's SHA-256 and compare it with the one on the page. Don't rely on a link you haven't checked.

   ![What the uploader says, and what the file says about itself. Neither is proof](images/program-about.png)

3. Look at **What the checks found**. Choose a place, such as **What it runs, line 1**, to jump to it.
4. Read **What Brigalow can read in it**. For an installer, that's the commands and scripts it runs, the services and files it installs, and the Windows settings it changes. For a program, it's only the web addresses in it.

   ![What the checks found, and what the installer would do](images/program-findings.png){.part}

5. Choose **download it to test**. The name ends in `.unsigned`, so it can't start by accident. Take that off on a spare computer that isn't connected to anything important, and try it there.
6. Choose **Approve this installer** or **Reject this installer**. For other files, the buttons say **program**, **library** or **ActiveX control**.

::: danger
Don't try it on your own computer. Nobody has approved it yet.
:::

## Ask yourself

- Do I know who made this, and have I checked that it's really theirs?
- Do we need it, and is this the latest version?
- If it runs commands or scripts, do I understand what each one does?
- Did it do only what I expected when I tried it?
- Would I be comfortable with it on every computer that trusts our signature?

If the answer to any of these is no, reject it and say what would fix it.

## What to look for

| The page says | Why it matters | Ask |
|---|---|---|
| Doesn't say who made it | Most finished software names its maker | Who made it, and how do we know? |
| Says it's from a well-known maker, but isn't signed | Those makers sign their own programs, so it may be a fake | Can we get the signed one from the maker? |
| Runs something **with full control of the computer** | It can change anything | What does the command do, in plain words? |
| Runs a script that isn't shown, or installs files from outside the installer | You can't read it, or the signature doesn't cover it | Can they put it inside the installer? |
| Installs a service, or starts something each time someone signs in | It keeps running after the installer finishes | Does it need to? |
| Adds a certificate for Windows to trust | Windows may then trust other things signed with it | Whose certificate is it, and why is it needed? |
| Is packed, or has extra data on the end | It can hide what's inside. Some ordinary installers do this too | Is there a version that isn't packed? |
| Can put code into other programs, or watch what people type | Attackers do this, and so do a few real tools | Why does this program need to? |
| Can use the internet | It can send information out, or fetch something later | What does it connect to? |

**Signing an installer doesn't sign the files inside it.** Brigalow lists them, but doesn't check whether they're signed or what they do. Ask the people who made it.

Findings marked **Note** don't change the result, such as a program that asks for administrator rights each time it starts.

# Send files from a build pipeline

A pipeline can upload files, check the result and download signed copies. It goes through the same checks, and anything risky still waits for a person.

## Before you start

Ask your administrator for:

- your organisation's ID and your project's ID
- a way for the pipeline to sign in: a **short-lived identity** or an **API token**

A short-lived identity is better, because there's no password to keep. We've tested it with GitHub, GitLab and Azure DevOps, and there are whole pipelines to copy below. A token works with any build system. Keep it in your build system's secret store, because it works like a password. It lasts up to 30 days, and stops sooner if an administrator turns it off or blocks the person who made it.

The commands use these names:

| Name | What it is |
|---|---|
| `BRIGALOW_TOKEN` | The API token |
| `ORG` and `PROJECT` | The two IDs |
| `ID` | The `id` in the answer to your upload |

## With an API token

```bash
B=https://brigalow.example

# Upload. The answer includes an id
curl --fail --data-binary @Get-Report.ps1 \
  -H "Authorization: Bearer $BRIGALOW_TOKEN" \
  "$B/v1/orgs/$ORG/projects/$PROJECT/scripts?name=Get-Report.ps1&reference=CHG0031337"

# Check on it
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" "$B/v1/orgs/$ORG/scripts/$ID"

# Download the signed copy
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" \
  "$B/v1/orgs/$ORG/scripts/$ID/signed" -o Get-Report.ps1
```

| Answer | What it means |
|---|---|
| 202 | The upload was accepted. The answer has the `id`, and any `warnings` |
| 401 | The token or identity is wrong, has expired or isn't trusted. Your administrator can usually see why in the audit log |
| 403 | The token isn't allowed to do this |
| 404 | There's no such file, or this token can't see it |
| 409 on the signed copy | It isn't signed, it's been blocked since, or its key has been turned off |
| 422 | The file wasn't accepted. The answer says why. To see it, use `--fail-with-body` instead of `--fail` |
| 429 | You already have a lot waiting, or sent too many requests. Wait a minute and send it again |

## With GitHub and no token

This gets **every** PowerShell and Office file in a repository signed, each time someone changes one. **Help** in Brigalow has the same steps, with your organisation's details filled in, under **Sign every script from GitHub**.

1. In your repository, make a folder called `.brigalow`. In that Help guide, choose **Download this script**, and put it in there.
2. Add a file called `.github/workflows/sign.yml` with this in it. The runner needs PowerShell 7, and has to be able to reach Brigalow:

```yaml
# Gets everything in this repository signed by Brigalow.
name: Sign scripts
on:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
  id-token: write
jobs:
  sign:
    # Your own runner, because it has to reach Brigalow.
    runs-on: self-hosted
    steps:
      # v7.0.1
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Get everything signed
        shell: pwsh
        run: >-
          ./.brigalow/Send-ForSigning.ps1 -Pipeline
          -Folder "$env:GITHUB_WORKSPACE"
          -SignedFolder "$env:RUNNER_TEMP/signed"
          -Server https://brigalow.example.gov.au
          -Organisation <organisation ID>
          -Project <project ID>
      # v7.0.2
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
        with:
          name: signed
          path: ${{ runner.temp }}/signed
          include-hidden-files: true
          if-no-files-found: error
```

3. Commit both to that branch. The workflow starts by itself. You can watch it on GitHub, under **Actions**.
4. The first run stops, because Brigalow doesn't trust the workflow yet. Its log has a few lines of details. If it says that nothing protects the branch, protect it first and run it again. Then send the details to your administrator. None of them are secret.
5. Once they've added it, choose **Re-run jobs**, then **Re-run failed jobs**. Do the same after a reviewer approves something.

What happens after each change is the same as in the Azure DevOps section below, except that GitHub doesn't try again by itself.

- **`id-token: write` is needed.** Without it, GitHub won't give the job an identity.
- **The runner has to be able to reach Brigalow.** If yours is private, run GitHub's runner on your own network. Never leave one connected to a public repository, because other people may be able to run their code on it.
- **If the answer is 401,** ask your administrator to look in the audit log. It usually says what didn't match.

## With GitLab and no token

Your administrator has to tell Brigalow which project and branch to trust. Put this in `.gitlab-ci.yml`. The runner needs `curl` and `jq`:

```yaml
sign:
  stage: build
  timeout: 15 minutes
  rules:
    - if: $CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_REF_PROTECTED == "true"
  id_tokens:
    BRIGALOW_TOKEN:
      aud: brigalow:$BRIGALOW_ORG
  variables:
    BRIGALOW_SERVER: https://brigalow.example
    BRIGALOW_ORG: <organisation ID>
    BRIGALOW_PROJECT: <project ID>
    FILE: Get-Report.ps1
  script:
    - |
      ask() {
        printf 'header = "Authorization: Bearer %s"\n' "$BRIGALOW_TOKEN" |
          curl --config - --fail-with-body --silent --show-error "$@"
      }
      SCRIPTS="$BRIGALOW_SERVER/v1/orgs/$BRIGALOW_ORG/scripts"
      ask --data-binary @"$FILE" -o upload.json \
        "$BRIGALOW_SERVER/v1/orgs/$BRIGALOW_ORG/projects/$BRIGALOW_PROJECT/scripts?name=$FILE" \
        || { cat upload.json; exit 1; }
      jq -r '.warnings[] | "Warning: \(.message)"' upload.json
      ID=$(jq -er .id upload.json)

      for try in $(seq 40); do
        STATUS=$(ask "$SCRIPTS/$ID" | jq -er .status)
        echo "$FILE: $STATUS"
        case $STATUS in scanning|signing|gating) sleep 15 ;; *) break ;; esac
      done
      [ "$STATUS" = signed ] || {
        echo "Not signed yet. See $BRIGALOW_SERVER/orgs/$BRIGALOW_ORG/scripts/$ID"; exit 1; }

      mkdir -p signed
      ask -o "signed/$FILE" "$SCRIPTS/$ID/signed"
  artifacts:
    paths: [signed/]
```

- **Keep `timeout` at an hour or less.** GitLab's identity lasts as long as the job is allowed to run, and Brigalow refuses one that lasts more than an hour.
- **It only works on the branch your administrator chose.** Merge requests and other branches are refused.

![The job in GitLab](../proof/gitlab/job.png)

## With Azure DevOps and no token

This gets **every** PowerShell and Office file in a repository signed, each time someone changes one. **Help** in Brigalow has the same steps, with your organisation's details filled in, under **Sign every script from Azure DevOps**.

1. In your repository, make a folder called `.brigalow`. In that Help guide, choose **Download this script**, and put it in there.
2. Add a file called `azure-pipelines.yml` with this in it. The agent needs PowerShell 7, and has to be able to reach Brigalow:

```yaml
trigger:
  - main
schedules:
  - cron: '*/30 * * * *'
    displayName: Collect approved files
    branches:
      include:
        - main
pool: <your pool>
steps:
  - checkout: self
    clean: true
  - pwsh: >-
      ./.brigalow/Send-ForSigning.ps1 -Pipeline
      -Folder "$(Build.SourcesDirectory)"
      -SignedFolder "$(Build.ArtifactStagingDirectory)/signed"
      -Server https://brigalow.example.gov.au
      -Organisation <organisation ID>
      -Project <project ID>
    displayName: Get everything signed
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  - publish: $(Build.ArtifactStagingDirectory)/signed
    artifact: signed
```

3. In Azure DevOps, open **Pipelines** and choose **New pipeline**. Choose **Azure Repos Git**, your repository, then **Existing Azure Pipelines YAML file**. Choose **Run**.
4. The first run stops, because Brigalow doesn't trust the pipeline yet. Its log has a few lines of details. Send those to your administrator. None of them are secret.
5. Once they've added it, run the pipeline again.

After that:

| Files | What the pipeline does |
|---|---|
| Haven't changed since they were signed | Collects the copy Brigalow signed before. Nobody approves it again |
| New or changed, and harmless | Gets them signed, in about a minute |
| New or changed, and could be risky | Fails, and lists the lines a reviewer has to read. It tries again every half hour, and passes once they've approved it |
| Blocked or rejected | Fails, and says why, on the line itself |

When everything's signed, the copies are in an artifact called **signed**. Deploy those, not the files in the repository. If the pipeline fails, there's no artifact, so nothing unsigned goes out by accident.

- **It stops trying once a build passes,** until something changes. If you can't wait half an hour, run it yourself.
- **To pass while files are waiting** for a reviewer, or for a service that Brigalow can't reach, add `-AllowWaiting` after `-Pipeline`. Those files are left out of the artifact, and the run shows a warning.
- **If it says that Brigalow can't reach a service,** nothing is wrong with your files. Approvals still count. Run the build again later, and it collects what was signed in the meantime.
- **To leave files out on purpose,** such as another company's scripts, add `-Exclude 'vendor/*'`. Every other PowerShell and Office file has to be signed, or the pipeline fails.
- **Azure DevOps Server,** the one you run yourself, can't prove which pipeline is running. Ask your administrator for an API token, and keep it in a secret variable called `BRIGALOW_TOKEN`. Then put `BRIGALOW_TOKEN: $(BRIGALOW_TOKEN)` under `env`, in place of the line above.

You don't need a service connection.

**Who can open the links in the log:** administrators, and the project's reviewers and auditors. The build sent those files, not you, so if you only upload, Brigalow says **Page not found**. You don't need the page. The build's log and its summary name every file that isn't signed, with the line and how to fix it, and a reviewer's reason if they said no.

**To see what's left of a big move,** look at the summary of the latest build. It counts the files in each state and lists every one that isn't signed. Files that haven't changed keep their result, so fixing one doesn't send the others to a reviewer again.

## Wait for the result

Check the status every 15 seconds or so, until it's one of the results below. A file that needs review can wait for days, so give the pipeline a time limit.

| `status` | What the pipeline should do |
|---|---|
| `scanning`, `signing`, `gating` | Wait |
| `awaiting_approval` | Tell someone it needs a reviewer, then wait or stop |
| `signed` | Download it |
| `blocked`, `rejected`, `expired` | Stop, and show a link to the file's page. `rejected` means a person said no |
| `failed` | Stop, and show `failure`, a short code for what went wrong, such as `key_off` when its signing key, or the key for its build record, has been turned off, `certificate_expired`, or `timestamp_unavailable`. Send the file again once that's fixed. If it's `record_changed`, tell your administrator straight away |

**If you go back to an earlier version,** and send it again after a newer one was signed, a reviewer has to approve it. So keep the signed files with each release, and deploy those. `Send-ForSigning.ps1` collects the earlier signed copies by itself.

**If an upload gets status 422 with `"code": "daily_limit"`,** you've sent as much as one person or build can in 24 hours. Nothing is wrong with the file. Stop, and send it again the next day. Status 429 is different: it means you have too many files being checked, so wait a minute and try again.

**With `"code": "not_set_up"`,** also status 422, your project can't sign that kind of file yet, because its key or its policies aren't there. Nothing is wrong with the file, and Brigalow didn't keep it. The answer's `error` says who has to do what. Send it again after that. `Send-ForSigning.ps1` shows the same message and sends the file at its next run.

## If the answer has a warning

The answer to an upload always has a list called `warnings`. It's usually empty. A warning doesn't stop the file being signed, so show its `message` in the pipeline's log and carry on.

```json
{
  "id": "0b0f7c1e-5d0a-4c57-9f0e-2f6a4c1d8e11",
  "warnings": [
    { "code": "unix-line-endings", "message": "This script has Mac or Linux line endings. ..." }
  ],
  "build": null
}
```

`build` is what the build system said about this build, such as its `repository`, `ref`, `commit` and `run`. It's also in the answer about a file's status. It's always `null` for a person and for an API token, even if they typed a commit somewhere.

| `code` | What it means |
|---|---|
| `unix-line-endings` | The script has Mac or Linux line endings. If someone later saves the signed copy in Notepad or Visual Studio Code, Windows can refuse to run it. Guide 2 explains why |

This is common when a pipeline runs on Linux, because Git often gives it scripts that way. To fix it, add these lines to `.gitattributes` in the repository that holds your originals:

```text
*.ps1 text=auto eol=crlf
*.psm1 text=auto eol=crlf
*.psd1 text=auto eol=crlf
*.ps1xml text=auto eol=crlf
```

**Keep `text=auto`.** Plain `text` damages scripts saved as UTF-16. These lines are for originals only. Signed copies need different ones, which are in guide 6.

## Find what one build signed

Each run of `Send-ForSigning.ps1` in a pipeline sends one folder, named after its repository and build, such as *tools, build 20261230.1*.

- **From the build:** its log has a link to its folder.
- **From Brigalow:** open **Folders** and choose it. The page lists every file, with what happened to each.
- **From a file:** open its page and look at **Where it came from**. It has the repository, the branch, the commit and the run.
- **From the list:** open **Signed files** and search for the file's name or fingerprint, or for the build. Each file says which build it came from, and so does the column **Folder or build** in the spreadsheet.

**Two pipelines in one repository can have the same build number,** because Azure DevOps counts for each pipeline by itself. **Sent by** on the folder's page says which pipeline it was.

**To see which runs collected a copy,** an administrator or auditor can choose **See who downloaded it** on the file's page. It gives the number of each run, which is also in that run's web address in Azure DevOps and GitHub. If nothing has changed since the last build, a run collects the copies it already had signed and sends nothing. So only this page and the audit log show that the run has them. Both have its ticket number too, if it used `-Ticket` with `Send-ForSigning.ps1` from version 1.90 or later. With an older copy of that script, look for the ticket in the run itself.

![Two runs that collected the same signed copy](images/downloads-build.png){.part}

**If the same script is in two builds,** it's signed once for each. The original has the same fingerprint both times, and the signed copies don't.

**If a run is started again,** it goes on with the folder it already has. Files that are signed aren't sent again.

## Office files, programs and installers

Office files, programs and installers go to the same address. They always wait for a reviewer, so a pipeline can't get one signed by itself.

For a program or installer, also say where it came from, or Brigalow refuses it. Add it to the end of the upload address, with any spaces and symbols URL-encoded:

```text
&origin=https://builds.example/482
```

For a file bigger than 50 MB, a build system can send only its fingerprint, through Brigalow's PKCS#11 module. The checks in these guides don't run then, so ask your administrator first.

# Get a whole folder signed

## Who this is for

Anyone with the **Submitter** role who has a lot of old scripts to sort out. Reviewers can start at *If you review them*.

You choose a folder, and Brigalow checks each file in it. One page shows what's signed, what needs a reviewer, what was blocked and what was left out. You get the signed copies back together, with a report.

## Before you start

- **Use a computer that can open the folder.** A shared drive works too.
- **Take out any passwords.** Old scripts often have some. Reviewers, auditors and administrators can read what you send.
- **Warn your reviewers if it's a big folder.** Each risky file needs its own decision, and each one has a time limit.

Your own files are never changed.

| Limit | Amount |
|---|---|
| Files in one folder, including the folders inside it | 1,000 |
| Size of each file | 20 MB |
| Files from folders being checked at once | 4 of the 6 places on Azure, so nobody else has to wait for yours |

If yours is bigger, send the folders inside it one at a time, or use a script (see *Without a browser*).

## Send the folder

1. Choose **Scripts** in the menu, then **Folders**.
2. Choose **Choose a folder** and pick yours.

   ![Brigalow counts what it can check before it sends anything](images/folder-choose.png)

3. Your browser may ask if you want to upload every file. Agree. Only the kinds Brigalow can check are sent.
4. Read how many files it found. If your team uses tickets, type the number.
5. Choose **Send and check**.
6. Keep the page open and your computer awake until everything is sent. Brigalow takes about 40 files, then waits for some to be checked before it takes more. In our test on Azure, 120 small scripts took about half an hour.

If it stops, open the folder in Brigalow and choose the same folder again. It carries on from there.

**A big folder can take longer than you can stay signed in.** That's an hour, however much you use the page. When it ends, the page says how many files were sent. Nothing you sent is lost:

1. Choose **Sign in and carry on**. After you've signed in, you're on the folder's page.
2. Under **Send this folder again**, choose the same folder.
3. Choose **Send what's new**. It carries on where it stopped.

To get the most out of an hour, sign out and in again just before you start. For hundreds of files, `Send-ForSigning.ps1` can sign in again by itself (see *Without a browser*).

While files are being sent, the page doesn't lock. Lock your computer if you walk away.

## Read the result

Once everything is sent, you can close the page. If your organisation has turned on email, you get one message at the end.

![A finished folder. Three of four files are signed, and one that Brigalow can't sign was left out. The vendor's own signed file doesn't count](images/folder-result.png)

| Group | What it means | What to do |
|---|---|---|
| **Needs review** | It could change something, so a person has to decide. Office files may need more people than scripts, and each file's page says so | Wait for a reviewer. You can't approve your own |
| **In progress** | It's being checked, or waiting its turn | Nothing |
| **Signed** | The checks found nothing risky, or a reviewer approved it | Download the signed copy |
| **Not signed** | It was blocked, rejected or withdrawn, nobody decided in time, or the checks couldn't finish | Open it to see why. Fix the original, or stop using it |
| **Left out** | Brigalow didn't check it. It may be already signed, too big, or a kind Brigalow doesn't sign, such as `.bat`, `.vbs` or `.xls` files, Access databases and Python | Read the reason beside it. It says what to do about that kind |

::: warning
**Left out doesn't mean safe.** Brigalow hasn't looked inside those files. It lists an Access, Outlook, Visio or Project file because it may have macros, not because it does. Files of other kinds, such as ordinary documents and pictures, aren't listed at all.
:::

If two files have the same name and are exactly the same inside, Brigalow checks and signs them once, and gives you both back.

**If two paths differ only in capital letters,** such as `Print/Get-Report.ps1` and `print/get-report.ps1`, Brigalow takes the first and leaves out the other. Linux and Git keep both, but Windows can't, so one would replace the other when you extract the signed copies. Rename one, then send them as a new folder.

## If a signed script needs one that wasn't signed

Scripts in a project often load each other. If one of them was rejected, blocked or left out, a signed script that loads it stops part way on a computer that only runs signed scripts. What it did until then stays done.

Once every file has a result, the folder's page lists the scripts you can't roll out yet, and which file each one needs. So do the script's own page and the report. It follows a chain, too: if `Deploy.ps1` loads `Step02.ps1`, and that loads a module that was rejected, both are listed.

![Signed scripts that need a file that wasn't signed](images/folder-unmet.png)

1. Open the file that isn't signed, and read why.
2. Fix it and send the folder again, or take out the line that loads it.
3. Roll the project out when the warning is gone. The other signed files in the folder can go out before that, if they're useful by themselves.

It counts scripts that are loaded with a dot, started with `&`, `powershell -File`, `Start-Process` or as a job, and modules. A name in a comment doesn't count.

**Sometimes it can't tell.** A script may start something whose name isn't written in it, such as `Start-Process $tool`. While other files in the folder aren't signed, the page lists those scripts too, under **Brigalow can't tell**. Ask whoever wrote the script, or try it.

![Scripts that Brigalow can't tell about](images/folder-hidden.png)

**Try the whole project on one test computer first, whatever the page says.** Brigalow doesn't know about a file that isn't in the folder, or one that a program starts.

### If it says that an older version checked some files

Before version 1.102, the checks only noted **that** a script starts something with `Start-Process`, as a job or in another copy of PowerShell. They didn't note **what**. So for those scripts, Brigalow can't say whether they need a file that isn't signed. While other files in the folder aren't signed, the folder's page names them, and so do the script's own page and the report.

![An older version checked two of these files](images/folder-older.png)

**It may be nothing.** Brigalow has only kept which version checked a file since 1.103, so it also names some that 1.102 checked properly.

- **You can wait.** Brigalow reads signed files again every day. After an upgrade, it gets to them all within about a day, and the notice goes away or turns into a clear answer.
- **A reviewer can have it done now.** Choose **Check them again now** on the folder's page, or **Check it again now** on one script's page. It takes a few minutes, or longer if people's uploads are waiting. You need to be one of the project's reviewers.
- **Nothing that was decided changes.** Brigalow only reads the files, and never runs them. The signature, the approval and what the first checks found stay as they are. It's the same look as every day, so if it finds something harmful, the file is blocked, as it would have been that night.
- **If it says that the last try didn't finish,** the part that checks files was busy or broken. Choose the button again later. Brigalow also tries again by itself.
- **If it says that the script sandbox is too old,** your administrator has to build its image again (SOP 12). Until then, no check can say more.
- **If Brigalow has deleted its copy,** it can't read it again. Send the folder again if you still need those files.

## Use the signed copies

1. On the folder's page, download the signed copies. They come as a `.zip` file with the same folders inside. **If it doesn't have everything, the name says so,** such as `Contoso.Tools - only 3 of 5 signed.zip`. It has whatever is signed when you choose the button, even if the page is older than that. A folder with more than 250 signed files, or over 100 MB of them, has several `.zip` files. Each name says which ones are in it, such as `Contoso.Tools - only 250 of 600 signed (251 to 500).zip`, and you need them all. Files that somebody else had signed already aren't counted. Don't give one with **only** in its name to anybody as the finished module: with `AllSigned` on, Windows won't load it.
2. In File Explorer, right-click the `.zip` file and choose **Properties**. If there's an **Unblock** box, tick it, then choose **OK**.

   ![Tick Unblock before you extract](../proof/folders/zip-unblock.png){.part width=7cm}

   You can skip this for scripts. In our test they ran either way. But without it, Windows marks every file inside as coming from the internet, and Office opens files like that in Protected View.

3. Choose **Extract all**, pick a new, empty folder, then choose **Extract**.

   ![Extract to a new folder](../proof/folders/zip-extract.png){.part width=11cm}

4. Open PowerShell in the new folder and try a few scripts. This lists the signature on every one:

   ```powershell
   Get-ChildItem -Recurse -Filter *.ps1 | Get-AuthenticodeSignature | Format-Table Status, Path
   ```

   ![Every signature is valid, and a signed script runs](../proof/folders/zip-check-and-run.png)

   If any says something other than `Valid`, see guide 6. When you're happy, copy the signed files over the old ones.

5. Keep your originals somewhere separate. You need them to make changes later.

::: warning
Don't delete the old folder. The `.zip` has only the signed files, so everything else would be lost.
:::

**Download the report (.csv)** gives you a list of every file, what the checks found and what happened to it. It opens in Excel, and is useful evidence for an assessor.

## Fix some and send them again

1. Change the files in the same folder.
2. Open the folder in Brigalow, and choose **Send this folder again** at the bottom.
3. Choose the same folder, then **Send what's new**.

Files that haven't changed aren't sent again, unless they were left out, couldn't be finished or nobody reviewed them in time. Signed copies you've put back are skipped.

**If the page that was sending them closed,** open the folder and choose **Send this folder again**. It carries on with the rest, and nothing is sent twice.

You can't replace a file while someone is still reviewing it. Open the old one and choose **Withdraw this script** first, or wait for their decision.

## Without a browser

For thousands of files, or a folder that needs checking every week, use `Send-ForSigning.ps1`. It sends everything, splits a big folder into parts of 1,000, and saves each signed copy in the same place under a new folder. Your originals stay as they are.

1. Ask your administrator for the script, and for the IDs of your organisation, your project and Brigalow's app in Microsoft Entra.
2. Install the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli-windows) if you don't have it. The script uses it to sign in as you, so there's no password to look after.
3. Open PowerShell in the folder with the script. Sign in, then send the folder:

   ```powershell
   az login --allow-no-subscriptions --scope api://<app ID>/cli

   .\Send-ForSigning.ps1 -Folder D:\ToSign -SignedFolder D:\Signed `
     -Server https://brigalow.example.gov.au -Application <app ID> `
     -Organisation <organisation ID> -Project <project ID>
   ```

4. Leave it running. It stops once every file has been checked, and says how many need a reviewer.

   ![When it finishes. This one used a token, and we've covered our address and IDs](../proof/folders/send-console.png)

5. When the reviewers have decided, run the same command again. It collects what they approved, and sends anything new or changed.

`Signing results.csv` in the new folder lists every file, what happened to it and why. Check that Windows accepts the signed copies, as in guide 6:

![Windows says each signed copy is valid](../proof/folders/send-valid.png)

 You can also watch in Brigalow, under **Scripts**, then **Folders**.

If Brigalow isn't available, it keeps trying for five minutes. If it stops part way, or you close it, run the same command again. Nothing is sent twice.

**If you can't use the Azure CLI,** your administrator can give you an API token instead. Leave out `-Application`, and paste the token when it asks. Treat it like a password. A folder sent that way belongs to the token, so you can't open it on the website.

## If you review them

1. Open **Approvals**. A folder with several files waiting shows once, with how many. Choose its name.
2. Choose **Review the next file**. Read it and decide, as in guide 5.
3. The button at the top then takes you to the next one.

There's no way to approve several at once, on purpose. By email, you get one message a day about a folder, not one for each file, and another before the first one closes.

# Questions people ask

**How long does it take?**
Usually a few minutes for a harmless script. If a file needs a reviewer, it depends on them.

**Can I sign a file that's already signed?**
Not a script, program or installer. A second signature would hide who approved the first. Upload your original instead. If a supplier signed it, ask your IT team to trust that supplier. For Office macros, Brigalow takes off the old signature and adds its own.

**Can I get Word, Excel and PowerPoint macros signed?**
Yes, if your organisation has turned that on. Guide 7 shows how.

**Can I get programs and installers signed?**
Yes, if your organisation has turned that on. Brigalow takes `.exe`, `.dll`, `.ocx` and `.msi` files. Guide 9 shows how.

**Does signed mean safe?**
No. It means your organisation accepted this exact file, and nobody has changed it since. The checks and reviewers can still miss something.

**Who can see my uploads?**
You, approvers, auditors and administrators, including project administrators. Other submitters can't.

If your organisation keeps teams apart, people with a role in only one project see that project's files. So another team's reviewers can't open yours. People with one of those roles for the whole organisation still can. If somebody stops a file that another team has as well, that team sees that it was stopped, and not by whom or why.

**I've changed teams. Where are my old team's files?**
You still see the ones you sent yourself. For the others, ask somebody in that team.

**Can I delete a file I uploaded?**
No. Brigalow keeps what was signed so it can be checked later. If you uploaded something private, such as a password, tell your administrator and change that password now.

**Does a signature expire?**
The file's page tells you. If it has a timestamp, it keeps working after your organisation's certificate expires. If it doesn't, the page says when it stops working. Upload your original again before then.

**My file was signed, but now I can't download it. Why?**
Open its page. It gives one of these reasons:

| The page says | What happened | What to do |
|---|---|---|
| **Now blocked** | Something harmful was found after it was signed, a threat list named it, or someone stopped it | Don't use the copy you have. Tell your IT security team |
| **Downloads of this script have stopped** | Your organisation turned off the key that signed it | Ask your IT security team before you use the copy you have. When there's a new key, upload your original again |
| **Brigalow has since deleted its copy** | It was older than your organisation keeps files | Your copy keeps working. If you don't have one, upload your original again |

**Can I run it on my own computer at home?**
That computer doesn't trust your organisation's certificate. A script shows as `UnknownError`, and Windows says a program's publisher is unknown.

**Why was my script sent for review when it's harmless?**
Brigalow only signs automatically when it recognises every command as one that reads, calculates or prints. When it isn't sure, it asks a person. Office macros, programs and installers always go to a person.

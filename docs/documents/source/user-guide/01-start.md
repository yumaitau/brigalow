# Getting started

## What Brigalow is for

Your computers can be set to run only PowerShell scripts your organisation has signed. Brigalow is where you get a script checked and signed.

If your organisation has turned it on, you can get the macros in Word, Excel and PowerPoint files signed here too. Guides 7 and 8 cover those.

A signature shows two things: your organisation accepted this script or macro, and nobody has changed it since. It isn't a promise that it can do no harm.

## Who does what

Your role is shown under your name, at the top right. You can have more than one.

| Role | What you can do |
|---|---|
| **Submitter** | Upload files and download the signed copies |
| **Approver** | Read risky scripts and all Office macros, and approve or reject them, but never your own |
| **Auditor** | Read every script and the audit log. Auditors can't change anything |
| **Project administrator** | Create projects and signing policies |
| **Administrator** | Manage people and projects, and read the audit log |
| **Key custodian** | Manage signing keys. Custodians can't upload or approve |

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

You stay signed in for up to an hour. If you're on a shared computer, sign out of Brigalow and of your work account when you finish.

## Find your way around

| Menu item | What's there | Who sees it |
|---|---|---|
| **Overview** | What needs your attention, and recent scripts | Everyone |
| **Scripts** | Upload scripts and Office files, search for them and download signed copies | Everyone |
| **Approvals** | Scripts and macros waiting for a decision. An orange number means some are waiting for you | Everyone |
| **Users** | Who can use Brigalow | Administrators |
| **Audit log** | Everything that has happened | Administrators and auditors |
| **Sentinel**, **Splunk** or **SIEM** | Whether your security team's system is getting a copy of the audit log | Administrators and auditors |
| **Threat lists** | Lists of harmful files and addresses that uploads are compared with | Administrators and auditors |
| **Email** | Whether Brigalow's emails are getting through | Administrators and auditors |
| **Help** | Short versions of these guides | Everyone |

## Emails you may get

If your organisation has turned on email, Brigalow writes to you when something needs you.

| If you | You get an email when |
|---|---|
| Review scripts | A script needs your decision, then a reminder if it's still waiting and another before it closes |
| Upload scripts | A reviewer approves or rejects your script, or nobody decided in time |

Scripts that are signed automatically don't send an email, because they only take a few minutes.

![An email to a reviewer](images/message.png)

**You can't approve from the email itself.** Choose **Read and decide**, sign in, read the script, then decide on its page.

**To check an email is real,** make sure its links go to the address you normally use for Brigalow. It never asks for your password or attaches a script. If you aren't sure, open Brigalow yourself. Anything waiting for you is there too.

# Get a script signed

## Who this is for

Anyone with the **Submitter** role.

![Getting a script signed](diagrams/guide-sign.png)

## Before you start

- **Finish the script.** Changing it after it's signed breaks the signature.
- **Take out any passwords.** Reviewers, auditors and administrators can read what you upload.
- **Check the file type.** This guide is for `.ps1`, `.psm1` and `.psd1`. For Word, Excel and PowerPoint files, use guide 7.
- **Check how it's saved.** If it has letters outside plain English, such as é, save it as *UTF-8 with BOM*. Guide 4 shows how.

## Upload your script

1. Choose **Scripts** in the menu.

   ![The Scripts page](images/scripts.png)

2. If your team uses tickets, type the number in **Ticket or change number (optional)**. People can search for it later.
3. Drag your files onto the box, or choose them.
4. Choose **Check and sign**.

| Limit | Amount |
|---|---|
| Files in one upload | 20 |
| Size of each script | 20 MB |
| Size of one upload | 100 MB |
| Your scripts being checked at once | 50 |

If a file isn't accepted, the page says which one and what to fix. The others carry on.

![One script is being checked, and two files weren't accepted](images/scripts-errors.png)

## Wait for the result

The checks usually take a few minutes. The page updates by itself, so you can close it and come back later.

![A script while it's being checked](images/checking.png)

The four steps across the page show where it's up to: **Uploaded**, **Checked**, **Reviewed** and **Signed**. A harmless script skips the review.

## Use the signed copy

![A signed script, ready to download](images/signed.png)

1. When the status is **Signed**, choose **Download signed script**.
2. Share and run only the downloaded copy.
3. Keep your original somewhere separate. You'll need it to make changes.

::: warning
Never edit the signed copy. Even one extra space breaks the signature. Change your original and upload it again.
:::

If you've lost your original, open the script's page and choose **Download the original**. It's saved with `.txt` on the end so it can't run by accident. Take that off the name before you use it.

## What's recorded

The audit log keeps your name, the script's name, the ticket number, the result and each download. Brigalow also keeps the script itself, so reviewers and auditors can see exactly what was signed.

# Understand the result

## Every status

| Status | What it means | What to do |
|---|---|---|
| **Checking** | The malware scan, code check and sandbox are running | Nothing. It usually takes a few minutes |
| **Signing** | It passed, and the signature is being made | Nothing. It takes a few seconds |
| **Needs review** | It could change something, or it's an Office file with macros, so a person has to decide | If you uploaded it, nothing |
| **Signed** | It passed every check, or a reviewer approved it | Download the signed copy and use that one |
| **Rejected** | A reviewer said no, and gave a reason | Make the change they asked for and upload it again |
| **Blocked** | The checks found something Brigalow never signs | Fix it and upload it again. Nobody can override a block |
| **Not reviewed** | Nobody decided in time | Upload it again and let a reviewer know |
| **Couldn't finish** | Something went wrong with Brigalow, not your script | Follow the advice on the script's page |

## What the checks look at

| Check | What it does |
|---|---|
| **Malware scan** | Compares the script with known malware, using ClamAV |
| **Code check** | Reads the code without running it, and looks for commands that could change something or hide something |
| **Threat lists** | Compares the file, and every domain, address and link in it, with lists of what attackers use. Your organisation chooses the lists |
| **Sandbox** | Runs the script in a sealed computer with no network, and records which programs it starts, which files it touches and what it tries to connect to. Data files (`.psd1`) are read but not run |

Office files get the first three checks, and only addresses in their macros and forms are compared. The sandbox can't run macros, so a person has to read them. See guide 7.

Each finding has an effect:

| Effect | What it means |
|---|---|
| **Note** | Worth knowing. It doesn't change the result |
| **Caution** | It might be fine, but a reviewer has to look |
| **Stops signing** | The script is blocked until this is taken out |

## Were any signs of an attack found?

Once a script has been checked, its page answers this directly. An *indicator of compromise* is something known to belong to an attack: a harmful file, or an address attackers use.

![Nothing found. The page lists what was compared](images/indicators-none.png)

| The page says | What it means |
|---|---|
| **No known indicators of compromise found** | The malware scan, the file and every address in it were compared, and nothing matched |
| **Indicators of compromise found** | Something matched. The page says what, and on which list |
| **No malware found, but addresses weren't compared** | The malware scan was clean, but there was no list of addresses to compare with |

Underneath, you can see each address the script mentions, and anything it tried to connect to in the sandbox.

"None found" means nothing matched what's known today. It isn't a promise that the script is safe.

## What the numbers beside a finding mean

A number such as **T1059.001 PowerShell** is a technique from MITRE ATT&CK, a public list of how attackers work. Choose it to read more. Ordinary scripts use many of the same techniques, so a number on its own doesn't mean something is wrong.

## What gets signed straight away

Scripts that only read files, calculate or print. These always need a reviewer:

- changing, creating or deleting files, settings, services or users
- using the network or other computers
- starting programs, or calling .NET directly
- reading event logs or Windows system details, with commands such as `Get-WinEvent` and `Get-CimInstance`
- commands the sandbox doesn't have, such as `Get-ADUser`
- handling passwords. `Get-Credential` is safer than writing one in the script, but it still needs a reviewer

Needing a review isn't a mark against your script. The sandbox runs Linux, so it can't try most Windows commands. A person has to look at those.

## While you wait for a reviewer

![Your own script, waiting for a reviewer](images/own.png)

The page names the people who can approve it, and when the request closes. If it's urgent, contact one of them. You can't approve your own script, even if you're an approver.

# Fix a script that wasn't signed

![Fixing a script that wasn't signed](diagrams/guide-fix.png)

## Find out why

1. Open **Scripts** and choose the script.
2. Read the red box at the top. It says why, who decided, when, and **What to do next**.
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
| Mentions an address which is on a threat list | If you didn't write that part, don't run the script, and tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the script again |

## If a reviewer rejected it

![A rejected script, with the reviewer's reason, name and time](images/rejected.png)

1. Read the reason beside **Why**.
2. If it isn't clear, contact the reviewer. Their name and sign-in are beside **Rejected by**.
3. Make the change and choose **Upload again**.

## If the upload wasn't accepted

**It's already signed.** Upload your original instead. If you only have the signed copy, delete everything from `# SIG # Begin signature block` to the end, then upload that.

**Save it as UTF-8 with BOM.** In Visual Studio Code:

1. Choose **UTF-8** at the bottom right.
2. Choose **Save with Encoding**.
3. Choose **UTF-8 with BOM**.

**Rename the file.** Use only letters, numbers, spaces, dots, dashes, underscores and brackets.

**You aren't allowed to upload that type of file.** Your administrator chooses which types each person can upload. Ask them if you need another.

## If it couldn't finish

![The checks couldn't finish. This is a fault with Brigalow, not the script](images/failed.png)

Upload it again. If it happens twice, tell your administrator and give them the script's name and the time.

# Review someone else's script

## Who this is for

Anyone with the **Approver** role. You're the last person to look before your organisation puts its name on this script, so take the time you need.

For a Word, Excel or PowerPoint file, read guide 8 as well.

![Reviewing a script](diagrams/guide-review.png)

## Open a script to review

1. Choose **Approvals**. The orange number is how many are waiting for you.
2. Under **Waiting for you**, choose **Review** beside one. The most urgent is first.

The list can also show other files, such as installers, if your organisation signs those too. You can't see inside them in Brigalow, so check with the person who asked.

![The Approvals page](images/approvals.png)

## Read the script

![A script waiting for a decision](images/review.png)

1. Look at **What the checks found**. Choose a line number to jump to that line.
2. Read all of **Source**. Don't stop at the lines that were flagged.
3. If it's very long, it's split into pages. The bar at the bottom tells you if you've only seen part of it.
4. For a very long script, choose **Download the original** and read it in an editor. It's saved as a text file, so it can't run by accident.

Then ask yourself:

- Do I understand what every line does?
- Is this the right person to be asking for it?
- Would I be comfortable with it running on every computer that trusts our signature?

If the answer to any of these is no, reject it or talk to the author first.

## What to look for

| Look for | Why it matters | Ask |
|---|---|---|
| Names of servers, or `*` | It may touch more than the author meant | Which computers should this run on? |
| Deleting or overwriting | It may not be reversible | What's the backup? Does it list what it will delete first? |
| Web addresses | What's there can change after you approve | Can the content go in the script instead? |
| Passwords or keys | Everyone who can read the script can read them | Can it use a managed identity or a vault? |
| Services stopping or restarting | People may be using them | When will it run? |
| Text you can't read | It may be hiding something | What does this part do, in plain words? |
| Something the ticket doesn't mention | It may have been slipped in | Why is this here? |

## Approve a script

1. Choose **Approve this script** at the bottom of the screen.
2. It's signed in a few seconds, unless your organisation needs a second approval.

## Reject a script

1. Choose **Reject this script**.
2. Type your **Reason**. Say what's wrong and what would fix it.
3. Choose **Reject this script** again.

The author sees your reason, your name and the time. Everyone else who can open the script can too, so don't put anything private in it.

| Instead of | Write |
|---|---|
| "Too risky" | "It restarts the service on every server. Name the three it should run on" |
| "No" | "It deletes profiles without listing them first. Add a preview, then ask for confirmation" |

One rejection stops the request, even if someone else has approved it.

## If you can't see the buttons

- It's your own script. The page says who can decide.
- Your organisation has named particular reviewers, and you aren't one of them.
- It was blocked. Nobody can approve a blocked script.
- You're a key custodian. Custodians can't approve anything.

## If you make a mistake

You can't change a decision after it's made.

- **You rejected the wrong script.** Ask for it to be uploaded again.
- **You approved the wrong script.** Tell your IT security team straight away. The signed copy keeps working wherever it's been saved.

# Run a signed script on Windows

![Running a signed script](diagrams/guide-windows.png)

## Check the signature

1. On the script's page in Brigalow, choose **Download signed script**.
2. In File Explorer, open the folder you saved it to. Type `powershell` in the address bar and press **Enter**.
3. Type this, with your script's name, and press **Enter**:

   ```powershell
   Get-AuthenticodeSignature ".\Your Script.ps1"
   ```

4. Look under **Status**.

| Windows says | What it means | What to do |
|---|---|---|
| `Valid` | The signature is good | Run it |
| `HashMismatch` | Something changed after it was signed | Download it from Brigalow again. To change it, edit your original and upload that |
| `NotSigned` | This is the original, not the signed copy | Download the signed copy |
| `UnknownError` | Usually, this computer doesn't trust your organisation's certificate yet | Ask your IT team to set it up |

## Run the script

Type this, with your script's name, and press **Enter**:

```powershell
& ".\Your Script.ps1"
```

For a module, which ends in `.psm1`, use this instead:

```powershell
Import-Module ".\Your Module.psm1"
```

If Windows asks whether to trust the publisher, check that the name is your organisation's before you agree. If you aren't sure, ask your IT team.

::: danger
If Windows says "running scripts is disabled on this system" or "is not digitally signed", don't change the setting yourself. Check that you're using the signed copy, then ask your IT team.
:::

## What breaks a signature

- Editing the script, even one space
- Copying the text into a new file
- Tools that change line endings or tidy up code, including some source control settings

If you keep signed scripts in Git, add this line to a file called `.gitattributes` in the repository, so Git leaves them alone:

```text
*.ps1 -text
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

## Before you start

- **Save it as a type that allows macros:**

  | Program | Files | Templates | Add-ins |
  |---|---|---|---|
  | Word | `.docm` | `.dotm` | |
  | Excel | `.xlsm` | `.xltm` | `.xlam` |
  | PowerPoint | `.pptm` | `.potm` | `.ppam` |

- **Take off any password for opening the file.** Brigalow can't read it otherwise.
- **Take out passwords and private information,** from the code and from the rest of the file. Reviewers, auditors and administrators can read the code, and Brigalow keeps a copy of the whole file.
- **Move old Excel macros into VBA.** Some old workbooks have macros on special sheets, called Excel 4.0 macros. A signature doesn't cover those, so Brigalow won't accept the file.

## Upload it

1. Choose **Scripts** in the menu.

   ![The Scripts page when Office files are turned on](images/macro-scripts.png)

2. If your team uses tickets, type the number in **Ticket or change number (optional)**.
3. Drag your files onto the box, or choose them. Scripts and Office files can go in the same upload.
4. Choose **Check and sign**.
5. Open the file's page and wait for a reviewer. It names the people who can decide, and shows what they decided.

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
| Mentions an address which is on a threat list | If you didn't write that part, tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the file again |

If a reviewer rejected it, their reason is on the file's page. Make the change in your own copy, then upload it again.

## Use the signed file

![Signed macros, ready to download](images/macro-signed.png)

1. On the file's page, choose **Download signed file**.
2. Share and use only that copy.
3. Open it in an up-to-date version of Word, Excel or PowerPoint on Windows.

To see who signed it, press **Alt+F11**, then choose **Tools** and **Digital Signature**.

Signing macros is new, so your IT team should have tested it with your version of Office. If a signed file doesn't work, tell them.

::: danger
If Office says macros are blocked or disabled, don't change the setting yourself. Check that you're using the signed copy, then ask your IT team.
:::

**Excel add-ins (`.xlam`) are different.** Excel blocks any add-in marked as coming from the internet, even a signed one. Ask your IT team how they give these out.

## Change the macros later

1. Change them in your own copy, not the signed one.
2. Upload your copy again. A reviewer reads the new version.

# Review Office macros

## Who this is for

Anyone with the **Approver** role. Guide 5 covers approving, rejecting and what to do about mistakes, and all of that works the same way here. This guide covers what's different.

::: warning
Brigalow can't run a macro to see what it does. **Your reading is the main check,** so take the time you need.
:::

## Read the macros

1. Open the file from **Approvals**.

   ![A workbook waiting for a decision](images/macro-review.png)

2. Look at **What the checks found**. Start with anything that runs by itself, starts another program or uses the internet. Choose a place, such as **Reports, line 7**, to jump to it.
3. Look at **Macros in this file**. A *module* is a page of code that can hold several macros. Code can also be behind a workbook, a sheet, a slide, a document or a form.

   ![What the checks found, and every macro in the file](images/macro-findings.png)

4. Read all of **Code**. Line numbers start again for each module, sheet or form, and match the ones in Office's editor. Plain English text stored in a form is listed under it, because code can use it. Pictures in a form aren't shown.

   ![The code, with the decision at the bottom of the screen](images/macro-code.png)

5. Choose **Approve these macros** or **Reject these macros**.

If there's a lot of code, choose **Download the code** and read it in an editor. You get a text file, so nothing in it can run.

::: danger
Don't open the original file on your own computer to see what it does. Its macros haven't been approved, and some run as soon as the file opens.
:::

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

# Send scripts from a build pipeline

A pipeline can upload scripts, check the result and download signed copies. It goes through the same checks, and anything risky still waits for a person.

## Before you start

Ask your administrator for:

- an API token, or a short-lived identity from your build system
- your organisation's ID and your project's ID

Keep a token in your build system's secret store. It works like a password, and it lasts up to 30 days.

The commands use these names:

| Name | What it is |
|---|---|
| `BRIGALOW_TOKEN` | The API token |
| `ORG` and `PROJECT` | The two IDs |
| `ID` | The `id` in the answer to your upload |

## Upload, wait and download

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
| 401 | The token is wrong, has expired or has been turned off |
| 403 | The token isn't allowed to do this |
| 404 | There's no such script, or this token can't see it |
| 409 on the signed copy | It isn't signed, or its key has been turned off |
| 429 | Too many requests. Wait a minute and try again |

Office files with macros go to the same address. They always wait for a reviewer, so a pipeline can't get one signed by itself.

Check the status every 15 seconds or so, until it's one of the results below. A script that needs review can wait for days, so give the pipeline a time limit.

| `status` | What the pipeline should do |
|---|---|
| `scanning`, `signing`, `gating` | Wait |
| `awaiting_approval` | Tell someone it needs a reviewer, then wait or stop |
| `signed` | Download it |
| `blocked`, `rejected`, `expired`, `failed` | Stop, and show a link to the script's page |

# Questions people ask

**How long does it take?**
Usually a few minutes for a harmless script. If it needs a reviewer, it depends on them.

**Can I sign a script I've already signed?**
No. Upload your original. A second signature would hide who approved the first.

**Can I get Word, Excel and PowerPoint macros signed?**
Yes, if your organisation has turned that on. Guide 7 shows how.

**Who can see my uploads?**
You, approvers, auditors and administrators, including project administrators. Other submitters can't.

**Can I delete a script I uploaded?**
No. Brigalow keeps what was signed so it can be checked later. If you uploaded something private, such as a password, tell your administrator and change that password now.

**Does a signed script expire?**
It depends on your organisation's settings. With a timestamp, it keeps working. Without one, it stops when the certificate expires. Ask your administrator which you have.

**My script was signed, but now I can't download it. Why?**
Its page says. Either its signing key has been turned off, or a threat list has named something in it since. If it's a threat list, don't run the copy you have, and tell your IT security team.

**Can I run it on my own computer at home?**
It'll show as `UnknownError`, because that computer doesn't trust your organisation's certificate.

**Why was my script sent for review when it's harmless?**
Brigalow only signs automatically when it recognises every command as one that reads, calculates or prints. When it isn't sure, it asks a person. Office macros always go to a person.

# User Guide 3 - Understand the result

## 3.1 Every status

| Status | What it means | What to do |
|----|----|----|
| **Checking** | The malware scan, code check and sandbox are running | Nothing. It usually takes a few minutes |
| **Signing** | It passed, and the signature is being made | Nothing. It usually takes a few seconds. If a service that Brigalow needs is away, the page says **Waiting to sign**. Brigalow keeps trying for 24 hours, and nobody has to approve the file again |
| **Needs review** | It could change something, or it’s an Office file, program or installer. A person has to decide | If you uploaded it, nothing |
| **Signed** | It passed every check, or a reviewer approved it | Download the signed copy and use that one |
| **Rejected** | A reviewer said no, and gave a reason | Make the change they asked for and upload it again |
| **Withdrawn** | Whoever uploaded it took it back before it was signed | Nothing. If you still need it signed, upload it again |
| **Blocked** | The checks found something Brigalow never signs | Fix it, or ask whoever made it to, and upload it again. Nobody can override a block |
| **Not reviewed** | Nobody decided in time | Upload it again and let a reviewer know |
| **Couldn’t finish** | Something went wrong with Brigalow, not your file | Follow the advice on the file’s page |
| **Needs a reviewer** | It’s signed, but nobody read it first. The rules have changed since, so someone should | If you uploaded it, nothing |
| **Now blocked** | It was signed, but something harmful was found later, or someone stopped it | Don’t use it. Tell your IT security team if anyone has a copy |

## 3.2 What the checks look at

| Check | What it does |
|----|----|
| **Malware scan** | Compares the file with known malware, using ClamAV |
| **Code check** | Reads the code without running it, and looks for commands that could change something or hide something |
| **Threat lists** | Compares the file, and every domain, address and link in it, with lists of what attackers use. Your organisation chooses the lists |
| **Sandbox** | Runs the script in a sealed computer with no network, and records which programs it starts, which files it touches and what it tries to connect to. Data files (`.psd1`) are read but not run |

The sandbox can’t run macros or Windows programs, so a person always decides on those. They get the first three checks:

- **Office files.** The code check reads the macros and forms, and only the addresses in those are compared.
- **Programs and installers.** The code check reads what the file says about itself, and what an installer would run and change. It can’t read everything a program does.

Each finding has an effect:

| Effect            | What it means                                |
|-------------------|----------------------------------------------|
| **Note**          | Worth knowing. It doesn’t change the result  |
| **Caution**       | It might be fine, but a reviewer has to look |
| **Stops signing** | The file is blocked until this is taken out  |

## 3.3 Were any signs of an attack found?

Once a file has been checked, its page answers this directly. An *indicator of compromise* is something known to belong to an attack: a harmful file, or an address attackers use.

![Nothing found. The page lists what was compared](images/indicators-none.png)

*Figure 1. Nothing found. The page lists what was compared*

| The page says | What it means |
|----|----|
| **No known indicators of compromise found** | The malware scan, the file and every address in it were compared, and nothing matched |
| **Indicators of compromise found** | Something matched. The page says what, and on which list |
| **No malware found, but addresses weren’t compared** | The malware scan was clean, but there was no list of addresses to compare with |

If nothing was found, choose that line to open the details. They list each address the file mentions, and anything a script tried to connect to in the sandbox.

Nothing found means nothing matched what’s known today. It isn’t a promise that the file is safe.

## 3.4 What the numbers beside a finding mean

A number such as **T1059.001 PowerShell** is a technique from MITRE ATT&CK, a public list of how attackers work. Choose it to read more. Ordinary files use many of the same techniques, so a number on its own doesn’t mean something is wrong.

## 3.5 What gets signed straight away

Your organisation may have a person read every script. If so, the page says that while it waits, and the rest of this section doesn’t apply.

Scripts that only read files, calculate or print, in ways Brigalow recognises. These always need a reviewer:

- changing, creating or deleting files, settings, services or users
- using the network or other computers, even just to read a file from a share such as `\\files\scripts`
- starting programs, or using .NET beyond simple things like text, dates and lists
- changing a property of something the script looked up, such as a file
- reading event logs or Windows system details, with commands such as `Get-WinEvent` and `Get-CimInstance`
- commands the sandbox doesn’t have, such as `Get-ADUser`. Your organisation may have chosen to trust common ones that only read. Brigalow’s **Help** says which applies to you
- anything that isn’t plain to read, such as a path the script works out as it runs, a class, or a command it finds with `Get-Command`
- handling passwords. `Get-Credential` is safer than writing one in the script, but it still needs a reviewer
- a password, key or token written in the script, even in a comment
- the same file as an older version, when a newer one has been signed since. Signing it would bring the old one back
- all the code of a file that someone stopped after it was signed, even with changes around it
- a new version of a script or module that an approved script uses, however small the change is
- a name in the code with a letter that only looks like an ordinary one, or, anywhere in the file, a character nobody can see or a space that isn’t an ordinary one. Text in quotes and comments can be in any language
- calling a function of your own that has no dash in its name

So does every Office file, program and installer, whatever the checks find.

Needing a review isn’t a mark against your script. The usual sandbox runs Linux, so it can’t try most Windows commands. A person has to look at those, unless your organisation has a Windows sandbox too.

A few habits help a harmless script get through on its own:

- **Write options in full.** Use `-Recurse`, not `-rec`.
- **Put a dash in the names of your own functions,** such as `Get-Total`.
- **Start each path with something plain:** a folder such as `C:\Logs`, a parameter, or `$PSScriptRoot`.
- **Save the file as “UTF-8 with BOM”** if it has a long dash, a curly quote or an accented letter in it. Without the BOM, Windows PowerShell 5.1 can read those as something else, and the script may break.

## 3.6 While you wait for a reviewer

![Your own script, waiting for a reviewer](images/own.png)

*Figure 2. Your own script, waiting for a reviewer*

**Waiting for** names the people who can approve it. If anyone with the Approver role can, whoever signed in last is first. **Decide by** says when the request closes. You can’t approve your own upload, even if you’re an approver.

**You can leave the page open.** It asks for news every half minute at first, and then every two minutes or so. Once somebody decides, the page changes by itself. A tab you aren’t looking at catches up when you go back to it. A folder’s page does the same.

- **If you’re typing, or a box is open, the page doesn’t change.** A box in the corner says **There’s news about this file**. Choose **Show what’s new** when you’re ready. What you typed on that page is gone after that.
- **Waiting doesn’t count as using the page.** It still locks, and you’re still signed out after an hour.
- **If it says that the page has stopped updating,** you’ve been signed out or your access has changed. Choose the button in that box.

## 3.7 If you find a mistake while it waits

You can take your own request back, so nobody spends time reading the wrong version.

1.  Open the file and choose **Withdraw this script** under **Found a mistake?** For another kind of file, the button names that kind.

    ![The button on your own waiting script](images/withdraw.png)

    *Figure 3. The button on your own waiting script*

2.  Say what’s wrong, if it helps the reviewers. They can see it, and it’s kept in the audit log.

3.  Choose **Withdraw this script** again. It’s off everyone’s list straight away.

4.  Fix your original file, then choose **Upload again**.

![A script its author withdrew](images/withdrawn.png)

*Figure 4. A script its author withdrew*

- **Only you can withdraw your files.** Approvers reject instead, and have to say why.
- **You can do it until the last approval comes,** even if someone has approved it already. After that, the page says it’s too late. If the signed copy shouldn’t be used, choose **Stop this file** on its page.
- **You can’t undo it.** To have the file signed after all, upload it again.
- **Nothing is hidden.** The file, any approval it had, your reason and the time all stay on its page and in the audit log. The file is deleted when other unsigned files are.
- **In a folder, it isn’t sent again** unless you change it. The folder shows it as **Withdrawn**. For `Send-ForSigning.ps1` it counts as rejected, with a note that says you withdrew it.
- **There’s no button while it’s being checked.** Wait for the checks to finish. If it’s harmless, it may be signed before you can do anything. Then just don’t use the copy.
- **A file sent by a build pipeline, or with an API token, can’t be withdrawn.** Ask an approver to reject it.

## 3.8 If it’s urgent, or the middle of the night

1.  Upload it now, with the incident number under **Ticket or change number**. The checks take a few minutes, and nobody can start reading until they’ve finished.
2.  Open its page and call the people under **Waiting for**, from the top. An email may not wake anyone.
3.  They have to sign in and read it themselves, on any computer that can reach Brigalow. Stay on the phone to answer questions.
4.  **If it needs two approvals and you can only reach one person,** they can approve it now, and it waits for the second. An administrator can also give someone suitable the **Approver** role on their **Users** page. That’s allowed, it works as soon as they next sign in, and it’s never quiet: every administrator gets an email, and it’s in the audit log. **It doesn’t help if your policy names its reviewers.** Then only those people can approve the file.
5.  **If nobody can approve it,** it can’t be signed tonight, and nothing in Brigalow changes that. Follow your organisation’s emergency change process, and write down exactly what was done.

> **Danger:** **Don’t go round it.** Turning off `AllSigned` lets every unsigned script run on that computer, not just yours. Don’t ask someone to approve what they haven’t read, and don’t use a second account to approve your own. The audit log keeps who uploaded and who approved, for good.

The next working day, upload the script if you didn’t, so there’s a signed copy for next time. If someone was given a role for the night, take it away again.

## 3.9 If only the author can answer, and they’re away

A reviewer has a question, the script is urgent, and its author is on leave. Brigalow has no messages of its own, and nobody else can answer in the author’s place.

**If you’re the reviewer:**

1.  Write to or call the author. Their address is on the script’s page, under **Uploaded**. The request goes on waiting until the time under **Decide by**.
2.  If you can’t reach them, ask their team who else knows the script. **Don’t approve it because it’s urgent.** If nobody can explain a line, that’s a reason to say no.
3.  Ask that person to upload the script themselves, from their own copy, with the same ticket number. Then they answer for it, and the audit log says so. They can take out the part that nobody can explain.
4.  Read theirs and decide. If it’s the same file, the page says that somebody else has sent it too.
5.  Reject the first one, and say why, such as “Not needed any more. INC-9001 was dealt with while you were away. Ask your team for the signed copy”. The author reads that when they’re back, and it’s off everyone’s list.

**If you’re the colleague:** you can’t open the author’s upload, because people who only upload see their own files. Get the script from where your team keeps it, such as Git. If the only copy is in Brigalow, a reviewer can choose **Download the original** and give it to you.

**If you’re going on leave** while something waits, tell your team what it’s for. If nobody needs it before you’re back, choose **Withdraw this script**, so no reviewer spends time on it. A request that nobody decides in time closes by itself, and you upload the script again.

**If a build sent it,** ask whoever changed the script last. The build’s repository knows who that was. Brigalow doesn’t.

# Find out what's signed before you turn anything on

Once Windows only runs signed scripts, the unsigned ones stop. `Get-SigningReport.ps1` tells you which ones those are first. It goes through a folder or a file share and lists every script and Office file with macros that it finds, and whether each one is signed. It also lists files that Brigalow doesn't sign, such as `.bat` files and Access databases, so that a clean result doesn't hide them.

**It only reads.** It never runs, changes, moves or uploads a file. If you ask, it also puts copies of the unsigned ones in new folders, ready to send to Brigalow.

![The report running on a file share](../proof/signing-report/report-console.png)

## Run it

1. Use a Windows computer that already trusts your signing certificate. The report shows what *that computer* trusts.
2. Copy [`Get-SigningReport.ps1`](../../scripts/windows/Get-SigningReport.ps1) to it. If the computer only runs signed scripts, get it signed in Brigalow first. A reviewer has to approve it, because it saves files.
3. Sign in as someone who can read every folder you want to check. It lists the ones it can't open.
4. Open Windows PowerShell or PowerShell 7 in the folder you copied it to, then:

   ```powershell
   .\Get-SigningReport.ps1 -Path \\files\scripts
   ```

   You can give several folders, with commas between them.

5. Open the report it names at the end. It's a spreadsheet (CSV), so Excel can sort and filter it.

On our test computer, it checked about 90 files a second on its own disk, and 30 a second over the network. **For a big share, run it on the file server itself.**

## Read the report

| Result | What it means | What to do |
| --- | --- | --- |
| **Not signed** | It has no signature | Send it to Brigalow, or delete it if nobody uses it |
| **Changed after signing** | Someone edited it, or an editor changed its line endings | **Find out who changed it and why** before you sign it again |
| **Signed, but not trusted here** | This computer doesn't trust whoever signed it | If you trust them, add their certificate. If not, find out where it came from |
| **Has an older macro signature** | Office accepts it, but someone could change the macros without breaking it | Send it to Brigalow for the newest kind |
| **Has the newest macro signature** | It has the kind of signature ASD recommends | Open it in Office to see who signed it. This report can't tell |
| **Signed** | Windows says the signature is good, and trusts who made it | Nothing |
| **No macros** | An Office file that could hold macros, but doesn't | Save it as an ordinary file, such as `.xlsx` |
| **Brigalow can't sign it** | A kind that can run things but that Brigalow doesn't sign, such as `.bat`, `.vbs` or `.xls` | Read the note beside it, or [the list below](#files-that-brigalow-doesnt-sign) |
| **Not checked** | An Access, Outlook, Visio, Project or Python file. The report goes by its name and doesn't open it, so it doesn't know whether there are macros or a signature | Ask its owner. [What to do about each](#files-that-it-doesnt-check) |
| **Couldn't be read** | You don't have permission, or it has a password | Ask its owner. **Don't assume it's fine** |
| **Not followed** | A link to another folder | Add the folder it points to, if you want it checked |

![The report, sorted into columns](../proof/signing-report/report-grid.png)

### Files that Brigalow doesn't sign

| Files | Can Windows check a signature on one? | What to do |
| --- | --- | --- |
| `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf` | **Yes,** if something other than Brigalow signed it. If so, the report says **Signed**, **Changed after signing** or **Signed, but not trusted here**, and who signed it | If it has no signature, rewrite it in PowerShell, or stop it with App Control |
| `.bat`, `.cmd` | No | Rewrite it in PowerShell. **App Control can't stop a batch file itself,** only the programs it starts |
| `.hta`, `.wsh` | No | Rewrite it in PowerShell, or stop it with App Control |
| Older Office files, such as `.doc`, `.xls`, `.xlsb` and `.ppt` | Office does that, not Windows | If it has macros, save it in a newer format, such as `.xlsm`. Brigalow can sign that |

We tested which kinds Windows can sign and check. **We didn't test whether Windows refuses to run an unsigned or changed `.vbs`, `.js` or `.wsf` file,** so don't count on it.

A folder with a website in it can have thousands of `.js` files. The report checks each one's signature, so it takes longer than it did in 1.119.

### Files that it doesn't check

These have **Not checked** under **Result**, and their program's name under **Kind**, so you can filter for them. The report never says that one has macros, because it doesn't know. It doesn't read them either, so a big database doesn't slow it down.

| Kind | Files | What to do |
| --- | --- | --- |
| **Access** | `.accdb`, `.mdb`, `.accda` | Ask its owner whether it has macros or code. If people need it, keep it in a trusted location that only a few people can change |
| **Access** | `.accde`, `.mde` | The same, and ask for the original too. Nobody can read any code in these |
| **Outlook** | `.otm` | Outlook keeps one person's macros in a file called `VbaProject.otm`. Ask whose it is. If they need the macros, they can sign them in Outlook's macro editor with a certificate of their own. If not, close Outlook and delete the file |
| **Visio** | `.vsdm`, `.vssm`, `.vstm` | Ask its owner. If it doesn't need macros, save it as `.vsdx`, `.vssx` or `.vstx` in Visio |
| **Project** | `.mpp`, `.mpt` | Ask its owner. If it has macros that nobody needs, delete them in Project |
| **Python** | `.py`, `.pyw` | Windows can't check a signature on one. Rewrite it in PowerShell, or keep it where only a few people can change it. Where nobody needs Python, App Control can stop Python itself |

**These lines are new after version 1.119.** Before that, the report didn't mention those files at all, **Brigalow can't sign it** was called **Can't be signed**, and a signed `.vbs` file got that result too. The columns are the same. If you compare with an older report, or filter on the old words, allow for both.

Add `-Programs` to check `.exe`, `.dll`, `.ocx` and `.msi` files too. There are usually a lot more of them.

## Send the unsigned files to Brigalow

```powershell
.\Get-SigningReport.ps1 -Path \\files\scripts -BatchFolder D:\ToSign
```

This also copies every unsigned script and Office file, and every one with an older macro signature, into `D:\ToSign`. It makes a folder for each 1,000 files, which is the most Brigalow takes at once. Inside, they keep the folders they came from.

![A batch, with the same folders as the share](../proof/signing-report/report-batch.png)

1. **Look through the copies first.** Delete what nobody uses, and take out any passwords.
2. Tell your reviewers, because each risky file needs its own decision.
3. Send them. For one or two batches, open **Scripts**, then **Folders** in Brigalow, and send one at a time. For more, [use a script](send-a-folder.md). It sends every batch and saves the signed copies.
4. The signed copies come back in the same folders, so you can copy them over the originals.
5. Run the report again. What's left is what still needs work.
6. Delete `D:\ToSign`.

Files that changed after they were signed aren't copied, because someone should look at them first. Nor are programs, because each needs a note about where it came from.

## Find out which files are current

An older signed version still says **Signed**, because its signature is still good. Brigalow knows which one is newest, so give the script its list:

1. Ask an administrator, or an auditor or reviewer who has access to the whole organisation, to do this. People who only upload see only their own files, and people whose role is in one project see only that project's files. If you're checking one team's folder, an auditor or reviewer for that team's project is enough. In Brigalow, open **Scripts**, then **Signed files**. Clear the search and choose **Download for Excel**. An incomplete list makes good files look unknown.
2. Copy the spreadsheet to the computer, and add `-SignedFiles`:

   ```powershell
   .\Get-SigningReport.ps1 -Path \\files\scripts -SignedFiles .\brigalow-signed-files.csv
   ```

The report gets six more columns, and a count of each result at the end. **Uploaded by**, **Approved by**, **Ticket or change number** and **Link** come straight from Brigalow's list. **In Brigalow** and **About that** say whether the file is still the one to use:

| In Brigalow | What it means | What to do |
| --- | --- | --- |
| **Current** | It's the newest signed copy with that name | Nothing |
| **Signed under another name** | A real signed copy of a file with a different name, which **About that** gives. An old version can be signed again as something else, and then renamed. A number that a browser adds, such as `Get-Thing (1).ps1`, doesn't count | Open its page, and check that it's what its name says |
| **Replaced by a newer one** | A real signed copy, but a newer file with that name has been signed. **About that** says when | Copy the newer one over it |
| **Blocked since it was signed** | Someone stopped it, or something harmful was found. **About that** says why | Delete it, and tell your security team |
| **Signed with a key that was turned off** | Your organisation stopped the key in an emergency | Don't run it, and ask your security team |
| **Needs a reviewer** | Nobody read it before it was signed, and today a person would have to. It still works | Ask a reviewer to read it |
| **Not a signed copy from Brigalow** | It isn't signed, somebody else signed it, or it's changed since | See **Result** |

Nothing is sent anywhere. The script compares fingerprints on your computer. You need `Get-SigningReport.ps1` and a spreadsheet from version 1.87 or later. The columns about people, and files whose key was turned off, need 1.95.

- **It goes by names.** Two different files with the same name in one project look like versions of each other, unless they were sent in folders and were in different places there.
- **A copy counts only if someone has downloaded it from Brigalow,** because that's when Brigalow notes its fingerprint. All real copies were.
- **An Office file changes when someone saves it,** so then it isn't recognised.

## What it can't tell you

- **Whether a macro signature is good.** It can see which kind a file has. Only Office can check it.
- **Whether an Access, Outlook, Visio, Project or Python file has macros, code or a signature.** It only says that the file is there.
- **Whether a script is safe.** A signed one only shows who signed it.
- **What's on people's own computers.** Run it there too, or use App Control's audit mode, which records what would have been stopped.

We test it on Windows with every change, in Windows PowerShell 5.1 and PowerShell 7. [What we tested](../proof/signing-report/README.md) has the details.

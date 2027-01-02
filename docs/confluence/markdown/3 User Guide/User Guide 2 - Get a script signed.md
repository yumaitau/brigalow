# User Guide 2 - Get a script signed

## 2.1 Who this is for

Anyone with the **Submitter** role.

![Getting a script signed](images/guide-sign.png)

*Figure 1. Getting a script signed*

## 2.2 Before you start

- **Finish the script.** Changing it after it’s signed breaks the signature.
- **Take out any passwords.** Reviewers, auditors and administrators can read what you upload. If your organisation keeps teams apart, that’s your project’s reviewers and auditors, and people with those roles for the whole organisation.
- **Check the file type.** This guide is for `.ps1`, `.psm1`, `.psd1` and `.ps1xml`. For Word, Excel and PowerPoint files, use guide 7. For programs and installers, use guide 9.
- **Check how it’s saved.** If it has letters outside plain English, such as é, save it as *UTF-8 with BOM*. Guide 4 shows how.
- **Use Windows line endings.** In Visual Studio Code, if it says **LF** at the bottom right, choose it, then **CRLF**. Save it either way. If you don’t, opening and saving the signed copy later can break its signature.

## 2.3 Upload your script

1.  Choose **Scripts** in the menu. If the page says **Nothing can be signed right now**, **Some files can’t be signed right now** or **Signing isn’t set up yet**, ask your administrator before you upload. If it says **Files can’t be signed here yet**, nobody has finished setting up your project, and Brigalow doesn’t take files for it until that’s done.

    ![The Scripts page](images/scripts.png)

    *Figure 2. The Scripts page*

2.  Drag your files onto the box, or choose them.

3.  If you see **Where did it come from?**, leave it empty. It’s only for programs and installers.

4.  If your team uses tickets, type the number in **Ticket or change number (optional)**. People can search for it later.

5.  Choose **Check and sign**.

| Limit                              | Amount |
|------------------------------------|--------|
| Files in one upload                | 20     |
| Size of each script or Office file | 20 MB  |
| Size of each program or installer  | 50 MB  |
| Size of one upload                 | 100 MB |
| Your files being checked at once   | 50     |

**Got more than 20?** Guide 12 shows how to send a whole folder.

**Do you write in Visual Studio Code?** You can do all this without leaving it. See the end of this guide.

If a file isn’t accepted, the page says which one and what to fix. The others carry on.

![One script is being checked, and two files weren’t accepted. This site takes only scripts](images/scripts-errors.png)

*Figure 3. One script is being checked, and two files weren’t accepted. This site takes only scripts*

## 2.4 Wait for the result

The checks usually take a few minutes. The page updates by itself, so you can close it and come back later.

![A script while it’s being checked](images/checking.png)

*Figure 4. A script while it’s being checked*

The four steps across the page show where it’s up to: **Uploaded**, **Checked**, **Reviewed** and **Signed**. A harmless script skips the review, unless your organisation has a person read every script.

## 2.5 If it says saving the signed copy could stop it running

Your script has Mac or Linux line endings, the hidden marks at the end of each line. It can still be signed, and the signed copy works. But if someone opens the signed copy in Notepad or Visual Studio Code and saves it, Windows can refuse to run it, even if they changed nothing.

![A script with Mac or Linux line endings](images/line-endings.png)

*Figure 5. A script with Mac or Linux line endings*

You can leave it as it is, if nobody will save the signed copy. To fix it:

1.  Open your original in Visual Studio Code.
2.  If it says **LF** at the bottom right, choose it, then **CRLF**.
3.  Save it, even if it already said **CRLF**. That fixes any lines that were different.
4.  Upload it again, and use the new signed copy.

If you upload several scripts at once, the **Scripts** page names the ones this applies to.

## 2.6 If you’re signing a module

A module is usually several files, and Windows checks each one. With `AllSigned` on, PowerShell won’t load a module until **every** one of these is signed:

| File | What it’s for | Who approves it |
|----|----|----|
| `.psm1` and `.ps1` | The module’s code | The checks, or a reviewer if anything’s risky |
| `.psd1` | Its list of contents | The same. A reviewer reads it if it loads anything besides its own code |
| `.ps1xml` | How its results look, and extra properties | Always a reviewer, because it can have code in it that runs when people use the module |

**A catalogue file (`.cat`) isn’t checked, listed or signed.** It holds the fingerprints of the module’s files, and signing changes every one of them. So if your module has one, delete it, or make a new one from the signed copies with `New-FileCatalog`. Brigalow can’t sign catalogues.

**Leave out what you don’t ship,** such as Pester tests. They nearly always need a reviewer, because Brigalow can’t tell what `Describe` and `It` will run.

**When you release a new version,** open the folder’s page and use **Send this folder again**. Only what changed is checked. If you start a new folder instead, every file is checked again, and a `.ps1xml` needs approving again. Old copies on servers still say `Valid`, so use guide 5 of the *Administrator Guide*, *Find out which files are current*, to find them.

If you miss a `.ps1xml` file, PowerShell says it “is not digitally signed”, and none of the module’s commands work. Send the whole folder (guide 12), and none get left behind.

## 2.7 Use the signed copy

![A signed script, ready to download](images/signed.png)

*Figure 6. A signed script, ready to download*

1.  When the status is **Signed**, choose **Download signed script**.

2.  If Microsoft Edge says it “could harm your device”, check the name, then choose **Keep**. Edge says this about every script, signed or not.

    ![Edge asks before it keeps a script](images/downloads-and-changes-edge-keep-script.png)

    *Figure 7. Edge asks before it keeps a script*

3.  Share and run only the downloaded copy.

4.  Keep your original somewhere separate. You’ll need it to make changes.

> **Warning:** If the page says **Download it before**, Brigalow deletes its copy after that date. If it says **Stops working**, get a new copy before that date by uploading your original again.
>
> Never edit the signed copy, or save it from an editor. Even one extra space breaks the signature. Change your original and upload it again.

If you’ve lost your original, open the script’s page and choose **Download the original**. It’s saved with `.txt` on the end so it can’t run by accident. Take that off the name before you use it.

If you find out that a signed file shouldn’t be used, open its page and choose **Stop this file**. Nobody can download it after that, and you can’t undo it. Tell your IT security team if anyone already has a copy.

## 2.8 From Visual Studio Code

Press **Ctrl+Shift+B** while you’re writing a script, and Brigalow checks it. What it finds is underlined on the line itself.

![A warning on the line that restarts a service, and in the list below](images/vs-code-needs-review.png)

*Figure 8. A warning on the line that restarts a service, and in the list below*

**Set it up once.** In Brigalow, choose **Help**, then **Get a script signed from Visual Studio Code**. It has six steps, and a task to paste that already has your organisation’s details. If you can’t see that guide, ask your administrator to turn on sign-in from the Azure CLI.

**Then, for each script:**

1.  Open it and press **Ctrl+Shift+B**. It takes about a minute.
2.  If it’s signed, use the copy in the folder called **Signed**, next to your script. Keep changing your own.
3.  If something is underlined, press **Ctrl+Shift+M** to list everything.

| Mark | What it means | What to do |
|----|----|----|
| Red | Brigalow won’t sign the script while this is in it, or a reviewer said no | Fix it, then press **Ctrl+Shift+B** again. If the checks blocked it, the message says how |
| Yellow | A reviewer has to read the script because of this | Wait for them, or change it if you don’t need it. Once they’ve approved it, press **Ctrl+Shift+B** again to get the signed copy |
| Blue | It’s worth knowing | Usually nothing |

A mark on the first line can be about the whole script.

![Red and yellow marks on a script that downloads code and runs it](images/vs-code-blocked.png)

*Figure 9. Red and yellow marks on a script that downloads code and runs it*

If you use Git, add `Signed/` to your `.gitignore` file.

## 2.9 Look after what’s been signed

**Every signed file has an owner, and at first that’s you, if you sent it.** Its page says so, under **Who looks after it**. You’re the one who hears if it’s stopped, turns up on a threat list or needs a reviewer.

If you change jobs, ask an administrator to hand your files to somebody else. They don’t have to be sent again. Who uploaded and who approved each one stays on record.

**Your organisation may ask you now and then whether a file is still needed.** It’s off unless an administrator turns it on. Each file’s page then has a date, **Look at it again by**. Two weeks before, you get an email, and the **Overview** says how many are waiting for you.

![A file that its owner is asked about](images/still-needed.png)

*Figure 10. A file that its owner is asked about*

1.  Open the file from the email or the **Overview**. To see all of yours, open **Signed files**, choose **Filter** and type `me` under **Owner**.
2.  Find out whether anybody still uses it. If you don’t know, ask the team it was made for.
3.  **If it’s needed,** say who uses it and what for, and choose **Still needed**. The next period starts that day. Auditors can read your answer.
4.  **If it isn’t,** choose **Stop it** and say why. Nobody can download it after that, Brigalow won’t sign the same file again, and you can’t undo it. **Copies already on computers still run,** so tell your IT security team.

| You may wonder |  |
|----|----|
| What if I do nothing? | The file can still be used. Nothing is stopped by itself. It’s listed as **Overdue**, where administrators and auditors see it. You don’t get a third email |
| Can I answer for all of them at once? | No. One click for hundreds of files wouldn’t be a review |
| Why am I asked about one file and not its older version? | You’re only asked about the newest one that can be used. If the same file was sent more than once, it’s the last time |
| The file isn’t mine | Ask an administrator to hand it to the right person |
| It says that my answer wasn’t saved | Somebody answered, stopped the file or handed it over while you had the page open. Go back to see how it is now |
| It says that you can’t stop this one | Ask an administrator. They can stop any file |

## 2.10 What’s recorded

The audit log keeps your name, the script’s name, the ticket number, the result and each download. Brigalow also keeps the script itself, so reviewers and auditors can see exactly what was signed.

# User Guide 4 - Fix a script that wasn't signed

For an Office file, see guide 7. For a program or installer, see guide 9.

![Fixing a script that wasn’t signed](images/guide-fix.png)

*Figure 1. Fixing a script that wasn’t signed*

## 4.1 Find out why

1.  Open **Scripts** and choose the script.
2.  Read the red box at the top. It says why, who decided, when, and **What to do next**. If the checks blocked a script, each reason has **To fix it** below it.
3.  Choose a line number to jump to that line.
4.  Fix your **original** file on your computer. You can’t edit a script in Brigalow.
5.  Choose **Upload again** and upload the fixed file. It’s checked from the start.

## 4.2 If it was blocked

![A blocked script. The page names the line that caused it](images/blocked.png)

*Figure 2. A blocked script. The page names the line that caused it*

| The page says | How to fix it |
|----|----|
| PowerShell can’t read this line | There’s a typing mistake. Open the script in Visual Studio Code or PowerShell ISE, which underline it in red |
| Downloads code and runs it | Download that code yourself, read it, put it in your script and upload the result |
| Decodes hidden text and runs it | Replace the encoded text with the ordinary commands it stands for |
| Starts PowerShell with a hidden, encoded command | Write the command in plain text instead of using `-EncodedCommand` |
| Runs a tool which is often misused to load malware | Use a PowerShell command instead of `certutil`, `bitsadmin`, `mshta` and similar. For example, use `Get-FileHash` instead of `certutil` |
| Changes Microsoft Defender settings | Take it out. Ask your IT team to change those settings centrally |
| Refers to password-stealing tools | Take the name out, even if it’s only in a comment |
| Tries to switch off antivirus script scanning | Take it out. If you didn’t write that part, don’t run the script, and tell your IT security team |
| Clears or removes event logs | Take it out |
| Loads a program straight from memory, or injects code | Take it out, or ask your IT team for another way to do the job |
| This file matches known malware, or is on a threat list | Don’t run it or upload it again. Tell your IT security team now |
| This same file was signed before, and then someone stopped it | Read the reason they gave on the file’s page. If there isn’t one, ask an administrator. Fix what’s wrong, then upload the changed file. Brigalow won’t sign the old one again |
| Mentions an address which is on a threat list | Don’t open the address. If you didn’t write that part, don’t run the script, and tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the script again |

## 4.3 If it’s harmless and was blocked all the same

The rules go by what the code says, so they sometimes stop something innocent, such as a script that looks for a tool attackers use. **Nobody can let one through,** not even an administrator. An address on a threat list is different: your security team can have it left out.

1.  Do what **To fix it** says, even if it feels unnecessary. Writing it another way usually takes a minute.
2.  If there’s no other way to write it, ask your administrator or IT service desk. Give them a link to the file’s page. They can read it, and may know another way to do the job.
3.  If the rule is wrong for everyone, whoever runs Brigalow can report it to its developers. The change comes with a new version.

Don’t split up words or hide them to get past the check. That’s what attackers do, so it’s stopped too, and a reviewer will ask why.

## 4.4 If it has a password or key in it

The page says **Looks like it has a password or key written in it**, and which line it’s on. A reviewer has to look, because everyone who can open the script can read it.

If it’s a real one, don’t wait for the reviewer:

1.  **Change that password or key now,** wherever it’s used. Taking it out of the script isn’t enough, because Brigalow keeps the file you uploaded.
2.  Have the script ask for it with `Get-Credential`, or get it from a vault your organisation uses.
3.  Open the old one and choose **Withdraw this script**, so nobody else has to open it. Then upload the new version.

Brigalow looks for names such as `Password` and `ApiKey`, logins in database connections, and keys with a well-known format. It can miss others.

## 4.5 If a reviewer rejected it

**If the page says that it was a mistake,** the reviewer has taken it back, and says why. Upload your script again as it is, and a reviewer decides again.

![A rejected script, with the reviewer’s reason, name and time](images/rejected.png)

*Figure 3. A rejected script, with the reviewer’s reason, name and time*

1.  Read the reason beside **Why**.
2.  If it isn’t clear, contact the reviewer. Their name and sign-in are beside **Rejected by**.
3.  Make the change and choose **Upload again**.

## 4.6 If the upload wasn’t accepted

**Brigalow isn’t available.** This is usually over in a minute. If you’d just sent something, it may not have been saved, so look under **Scripts** before you send it again. If you were signing out, you may still be signed in, so try again.

**It’s already signed.** Upload your original instead. If you only have the signed copy, delete everything from `# SIG # Begin signature block` to the end, then upload that. For a whole folder, `Send-ForSigning.ps1 -RemoveSignatures` does it for you, without changing your files. Don’t do either to a supplier’s scripts: ask your IT team to trust the supplier instead.

**Save it as UTF-8 with BOM.** In Visual Studio Code:

1.  Choose **UTF-8** at the bottom right.
2.  Choose **Save with Encoding**.
3.  Choose **UTF-8 with BOM**.

In Notepad, choose **File**, **Save as**, then **UTF-8 with BOM** beside **Encoding**.

**Rename the file.** Use only letters, numbers, spaces, dots, dashes, underscores and brackets, and at most 200 of them.

**This isn’t a script, whatever its name says.** It’s a document, a program or a compressed file that somebody renamed to `.ps1`. Open it with what made it, and upload the script itself.

**You aren’t allowed to upload that type of file.** Your administrator chooses which types each person can upload. Ask them if you need another.

**Signing Office macros, or programs and installers, isn’t turned on.** Ask your administrator.

## 4.7 If it’s waiting to sign

![It’s approved, and it’s signed by itself once the service is back](images/waiting-service.png)

*Figure 4. It’s approved, and it’s signed by itself once the service is back*

The file has passed or been approved, and a service that Brigalow needs is away. You don’t have to do anything, and nobody has to approve it again. Brigalow keeps trying for 24 hours. If the service is still away then, the page says **Couldn’t finish**.

**If it shouldn’t be signed after all,** open its page and choose **Stop this file**, then say why. Whoever uploaded it can do that, and so can a reviewer or an administrator. It works until the moment it’s signed.

## 4.8 If it couldn’t finish

![The checks couldn’t finish. This is a fault with Brigalow, not the script](images/failed.png)

*Figure 5. The checks couldn’t finish. This is a fault with Brigalow, not the script*

Read what the page says went wrong, then:

- **The signing certificate has expired, or a signing key is off:** tell your administrator. Uploading it again won’t help until that’s fixed.
- **What was waiting to be signed no longer matched what was uploaded and approved:** tell your administrator straight away. Someone may have changed Brigalow’s records.
- **Anything else:** upload it again. If it happens twice, tell your administrator, with the script’s name and the time.

# User Guide 7 - Get Office macros signed

## 7.1 Who this is for

Anyone with the **Submitter** role who has a Word, Excel or PowerPoint file with macros.

Your organisation has to turn this on first. If the **Scripts** page doesn’t mention Office files, ask your administrator.

![Getting Office macros signed](images/guide-macros.png)

*Figure 1. Getting Office macros signed*

## 7.2 What gets signed

![What happens to each part of your file](images/macro-parts.png)

*Figure 2. What happens to each part of your file*

- **Brigalow signs the macros and any forms.** Changing either one removes the signature.
- **Nobody reads or signs the rest,** such as cells, text and pictures. The malware scan covers the whole file, but the signature isn’t a promise that those parts are right or safe.
- **A person reads every macro before it’s signed,** even if the automatic checks find nothing. Brigalow can’t run a macro safely to see what it does.
- **The file’s page lists what the code can do** in plain words, for you and the reviewer. Check that it’s what you expect. If something surprises you, ask whoever wrote the macros before a reviewer does. Guide 8 explains each part.

## 7.3 Before you start

- **Save it as a type that allows macros:**

  | Program    | Files                                | Templates | Add-ins |
  |------------|--------------------------------------|-----------|---------|
  | Word       | `.docm`                              | `.dotm`   |         |
  | Excel      | `.xlsm`                              | `.xltm`   | `.xlam` |
  | PowerPoint | `.pptm`, or `.ppsm` for a slide show | `.potm`   | `.ppam` |

  Brigalow reads and signs a `.ppsm` file exactly like a `.pptm` file. We haven’t opened a signed one in PowerPoint yet, so try yours before you share it.

- **Take off any password for opening the file.** Brigalow can’t read it otherwise.

- **Take out passwords and private information,** from the code and from the rest of the file. Reviewers, auditors and administrators can read the code, and Brigalow keeps a copy of the whole file.

- **Move old Excel macros into VBA.** Some old workbooks have macros on special sheets, called Excel 4.0 macros. A signature doesn’t cover those, so Brigalow won’t accept the file.

## 7.4 Upload it

1.  Choose **Scripts** in the menu.

    ![The Scripts page when Office files are turned on](images/macro-scripts.png)

    *Figure 3. The Scripts page when Office files are turned on*

2.  Drag your files onto the box, or choose them. Scripts and Office files can go in the same upload.

3.  If your team uses tickets, type the number in **Ticket or change number (optional)**.

4.  Choose **Check and sign**.

5.  Open the file’s page and wait for a reviewer. It names the people who can decide, and shows what they decided. If it needs more than one person, it says how many have approved it so far.

The limits are the same as for scripts: 20 MB for each file, and 20 files or 100 MB in one upload.

## 7.5 If the file isn’t accepted

| The page says | What to do |
|----|----|
| Brigalow can’t sign macros in this type of file | In Office, choose **Save As** and pick the type the page names, such as `.xlsm` instead of `.xls` |
| Files of this type can’t have macros, or there are no macros in this file | There’s nothing to sign. Check that you chose the right file |
| This file has a password or is in an older format | Take off the password, save it as `.docm`, `.xlsm` or `.pptm`, and upload that |
| This file isn’t the type its name says | Use **Save As** in Office to change the type. Renaming a file doesn’t change it |
| This workbook has Excel 4.0 macros | Rewrite them in VBA and delete the macro sheets |
| The whole document has a digital signature | Remove that signature in Office, under **File** then **Info** |
| This file is too big to check | Take out large pictures or data, or move the macros into a smaller file |
| Brigalow can’t read this file | Open it in Office, save it and upload the new copy |
| These macros were written with a language setting Brigalow can’t read yet | Brigalow can’t sign this file. Tell your administrator |
| Signing Office macros isn’t turned on for this project | Ask your administrator |

## 7.6 If it was blocked

![A blocked workbook. The page names the macro and line that caused it](images/macro-blocked.png)

*Figure 4. A blocked workbook. The page names the macro and line that caused it*

Nobody can override a block. If you didn’t write the macros, **don’t open the file**. Ask the person who did, or tell your IT security team.

| The page says | How to fix it |
|----|----|
| Starts PowerShell with a hidden command | Put the PowerShell in its own script, get that signed, and start the signed script instead |
| Downloads something, saves it and starts a program | Ask your IT team to install what the macro needs, so it doesn’t have to download it |
| Uses a tool which is often misused to load malware | Take out `mshta`, `certutil`, `rundll32` or whichever tool it names. Ask your IT team for another way to do the job |
| Changes Office’s own macro security settings | Take it out. Only your IT team should change those |
| Uses Windows functions for putting code into memory | Take it out. If you didn’t write that part, tell your IT security team |
| Refers to password-stealing tools | Take the name out, even if it’s only in a message |
| This file matches known malware, or is on a threat list | Don’t open it or upload it again. Tell your IT security team now |
| Mentions an address which is on a threat list | Don’t open the address. If you didn’t write that part, tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the file again |

If a reviewer rejected it, their reason is on the file’s page. Make the change in your own copy, then upload it again.

## 7.7 Use the signed file

![Signed macros, ready to download](images/macro-signed.png)

*Figure 5. Signed macros, ready to download*

1.  On the file’s page, choose **Download signed file**.
2.  **Clear the download mark before you share it.** Right-click your copy and choose **Properties**. Tick **Unblock**, then choose **OK**. Guide 9 has a picture.
3.  Share and use only that copy.
4.  Open it in an up-to-date version of Word, Excel or PowerPoint on Windows.

![A form in a signed workbook, open in Excel](images/windows-lab-excel-form.png)

*Figure 6. A form in a signed workbook, open in Excel*

Windows marks every file you download, and the mark goes with it to a shared folder. If you leave it, the file opens in Protected View for everyone. A form that shows as soon as the file opens can also give an error the first time.

To see who signed it, press **Alt+F11**, then choose **Tools** and **Digital Signature**.

If a signed file doesn’t work, tell your IT team, and say which version of Office you have.

> **Danger:** If Office says macros are blocked or disabled, don’t change the setting yourself. Download the signed copy again and try that. If it still won’t run, ask your IT team.

**Excel add-ins (`.xlam`) are different.** Excel blocks any add-in marked as coming from the internet, even a signed one. Ask your IT team how they give these out.

## 7.8 Change the macros later

1.  Change them in your own copy, not the signed one.
2.  Upload your copy again. A reviewer reads the new version.

If you change a macro in the signed copy by mistake, Office warns you when you save it. Choose **Cancel save**.

![Excel says that saving will discard the signature](images/office-macros-excel-editing-macro.png)

*Figure 7. Excel says that saving will discard the signature*

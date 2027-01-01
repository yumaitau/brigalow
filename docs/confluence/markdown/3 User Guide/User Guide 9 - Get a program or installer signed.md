# User Guide 9 - Get a program or installer signed

## 9.1 Who this is for

Anyone with the **Submitter** role who has a program (`.exe`), a library (`.dll` or `.ocx`) or an installer (`.msi`).

Your organisation has to turn this on first. If the **Scripts** page doesn’t mention programs, ask your administrator.

![Getting a program or installer signed](images/guide-programs.png)

*Figure 1. Getting a program or installer signed*

## 9.2 What gets signed

- **Brigalow signs the whole file.** Changing any part of it breaks the signature.
- **Signing an installer doesn’t sign the files inside it.** If your team built the program too, get that signed first. Build the installer with the signed copy, then get the installer signed.
- **A person decides on every one,** even if the automatic checks find nothing. Nobody can read a finished program the way they can read a script, and Brigalow can’t run one. So a signature isn’t a promise that it’s safe.
- **Windows doesn’t insist on a signature by itself.** It runs unsigned programs too, unless your IT team stops them with App Control.

## 9.3 Before you start

- **Check that it isn’t already signed.** If the maker has signed it, you don’t need Brigalow. Ask your IT team to trust that publisher instead.
- **Use the finished file,** up to 50 MB. Take it out of a `.zip` first.
- **Find out where it came from.** Reviewers rely on this, and Brigalow won’t accept the file without it.
- **Take out any passwords.** People can find them in a finished program, and Brigalow keeps a copy of the whole file.

## 9.4 Upload it

1.  Choose **Scripts** in the menu.

    ![The upload form when programs and installers are turned on](images/program-upload.png)

    *Figure 2. The upload form when programs and installers are turned on*

2.  Drag your files onto the box, or choose them. If they came from different places, upload them separately.

3.  Fill in **Where did it come from?** Say who made it and where you got it.

4.  If your team uses tickets, type the number in **Ticket or change number (optional)**.

5.  Choose **Check and sign**.

6.  Open the file’s page and wait for a reviewer. It names the people who can decide, and shows what they decided. If it needs more than one person, it says how many have approved it so far.

| Instead of | Write |
|----|----|
| “From the supplier” | “Label Designer 4.2, from the maker’s download page: https://example.com/downloads” |
| “We built it” | “Built by the Tools team from version 2.1: https://builds.example.gov.au/tools/482” |

One upload can have 20 files or 100 MB. If your file is bigger than 50 MB, ask your administrator. A build system can get it signed another way, but Brigalow doesn’t check it then.

## 9.5 If the file isn’t accepted

| The page says | What to do |
|----|----|
| Say where this came from | Fill in **Where did it come from?** and upload it again |
| Someone has already signed this file | The page names them. Ask your IT team to trust that publisher |
| Brigalow can’t sign a `.zip` file | Take out the programs and installers inside it, and upload those. It’s the same for `.7z`, `.cab` and `.iso` |
| Brigalow can’t sign `.msix` files yet | Ask the maker for an `.exe` or `.msi`. It’s the same for `.appx` and `.msp` |
| Windows drivers need Microsoft’s own signature | Ask the maker for a driver that Microsoft has signed |
| This is a patch or a transform, not a complete installer | Upload the complete installer |
| There’s more in this installer than Brigalow can check | It has over 10,000 separate parts, or very long text used over and over. Almost no installer does. Have your build tool put its files in one cabinet, then build it again |
| This file isn’t the type its name says | Rename it to match what it is, or build it again |
| Brigalow can’t read this file | It may be damaged. Download it or build it again |
| Signing programs and installers isn’t turned on for this project, or you aren’t allowed to upload them | Ask your administrator |

## 9.6 If it was blocked

![A blocked installer. The page names the command that caused it](images/program-blocked.png)

*Figure 3. A blocked installer. The page names the command that caused it*

Nobody can override a block. **Don’t run the file.**

- **If a supplier made it,** tell your IT security team. Then send the supplier the reason, and ask for a new version.
- **If your team built it,** make the change below and upload the new version.

| The page says | How to fix it |
|----|----|
| Starts PowerShell with a hidden command | Write the command in plain text, or put it in a script and get that signed |
| Downloads code and runs it | Put what it needs inside the installer |
| Uses a tool which is often misused to load malware | Use an ordinary part of your installer tool instead of `mshta`, `certutil` or whichever tool it names |
| Changes Microsoft Defender settings | Take it out. Only your IT team should change those |
| Makes Windows start a different program in place of another | Take it out. If you didn’t build it, tell your IT security team |
| Refers to password-stealing tools | Take the name out, even if it’s only in a message |
| This file matches known malware, or is on a threat list | Don’t run it or upload it again. Tell your IT security team now |
| Mentions an address which is on a threat list | If you didn’t build it, tell your IT security team. If you know the address is safe, ask them to have it left out, then upload the file again |

If a reviewer rejected it, their reason is on the file’s page.

## 9.7 Use the signed copy

![A signed installer, ready to download](images/program-signed.png)

*Figure 4. A signed installer, ready to download*

1.  On the file’s page, choose the orange download button, such as **Download signed installer**. If Microsoft Edge holds it back, see *If Edge holds the file back* below.
2.  **Clear the download mark before you share it.** Right-click your copy and choose **Properties**. Tick **Unblock**, then choose **OK**.
3.  To check the signature, open **Properties** again and choose **Digital Signatures**. Your organisation’s name should be there.
4.  Share and use only that copy.

![Clear the mark](images/windows-lab-clear-download-mark.png) ![Check the signature](images/windows-lab-digital-signatures.png)

The first picture shows **Unblock**, near the bottom. The second shows the signature.

Windows marks every file you download, and the mark goes with it to a shared folder. If you leave it, Windows 11 may stop the program, and Windows Server asks everyone whether they really want to run it. In PowerShell, `Unblock-File` clears it too.

When an administrator runs the signed installer, Windows shows your organisation’s name and the name of the file.

![Windows names the publisher and the installer](images/windows-lab-installer-prompt.png)

*Figure 5. Windows names the publisher and the installer*

## 9.8 If Edge holds the file back

Edge may say the file “isn’t commonly downloaded”. It says this about programs few people use, even signed ones.

1.  Point at the message, choose the three dots, then **Keep**.
2.  Check that **Publisher** is your organisation. If it isn’t, choose **Cancel** and ask your IT team.
3.  Choose the arrow beside **Delete**, then **Keep anyway**.

![Edge names the publisher before you keep the file](images/downloads-and-changes-edge-program-keep-anyway.png)

*Figure 6. Edge names the publisher before you keep the file*

## 9.9 If Windows stops it or asks a question

| Windows says | What it usually means | What to do |
|----|----|----|
| Windows protected your PC | The file still has its download mark. Windows 11 can show this even when it’s signed, such as for a program from a downloaded zip | Clear the mark on the shared copy, and don’t tell people to choose **Run anyway** |
| Do you want to run this file? | The file still has its download mark, or Windows doesn’t know the shared folder is on your own network | Clear the mark on the shared copy. If Windows still asks, tell your IT team |
| The publisher is unknown | It’s the original, or this computer doesn’t trust your organisation’s certificate yet | Check that you’re using the signed copy, then ask your IT team |
| Your organization used App Control for Business to block this app | It isn’t signed, or it changed after it was signed | Download the signed copy again. If that’s blocked too, ask your IT team |
| The system administrator has set policies to prevent this installation | The same, for an installer. You may see error 1625 | The same |

![Windows asks about a signed program that still has its download mark](images/windows-lab-program-asks-first-message.png)

*Figure 7. Windows asks about a signed program that still has its download mark*

![App Control stops an unsigned program](images/windows-lab-app-control-stops-unsigned.png)

*Figure 8. App Control stops an unsigned program*

The pictures and messages are from Windows Server 2025. On Windows 11, a file that still has its download mark shows this instead:

![Windows 11 stops a signed program that still has its download mark](images/windows-11-downloaded-program.png)

*Figure 9. Windows 11 stops a signed program that still has its download mark*

## 9.10 When there’s a new version

Upload the new version. A reviewer looks at it from the start, even if they approved the last one.

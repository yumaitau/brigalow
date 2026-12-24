# User Guide 2 - Get a script signed

## 2.1 Who this is for

Anyone with the **Submitter** role.

![Getting a script signed](images/guide-sign.png)

*Figure 1. Getting a script signed*

## 2.2 Before you start

- **Finish the script.** Changing it after it’s signed breaks the signature.
- **Take out any passwords.** Reviewers, auditors and administrators can read what you upload.
- **Check the file type.** This guide is for `.ps1`, `.psm1` and `.psd1`. For Word, Excel and PowerPoint files, use guide 7. For programs and installers, use guide 9.
- **Check how it’s saved.** If it has letters outside plain English, such as é, save it as *UTF-8 with BOM*. Guide 4 shows how.
- **Use Windows line endings.** In Visual Studio Code, if it says **LF** at the bottom right, choose it, then **CRLF**, and save. If you don’t, opening and saving the signed copy later can break its signature.

## 2.3 Upload your script

1.  Choose **Scripts** in the menu.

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

If a file isn’t accepted, the page says which one and what to fix. The others carry on.

![One script is being checked, and two files weren’t accepted. This site takes only scripts](images/scripts-errors.png)

*Figure 3. One script is being checked, and two files weren’t accepted. This site takes only scripts*

## 2.4 Wait for the result

The checks usually take a few minutes. The page updates by itself, so you can close it and come back later.

![A script while it’s being checked](images/checking.png)

*Figure 4. A script while it’s being checked*

The four steps across the page show where it’s up to: **Uploaded**, **Checked**, **Reviewed** and **Signed**. A harmless script skips the review.

## 2.5 Use the signed copy

![A signed script, ready to download](images/signed.png)

*Figure 5. A signed script, ready to download*

1.  When the status is **Signed**, choose **Download signed script**.
2.  If Microsoft Edge says it “could harm your device”, check the name, then choose **Keep**. Edge says this about every script, signed or not.
3.  Share and run only the downloaded copy.
4.  Keep your original somewhere separate. You’ll need it to make changes.

> **Warning:** If the page says **Download it before**, Brigalow deletes its copy after that date. Yours keeps working.
>
> Never edit the signed copy, or save it from an editor. Even one extra space breaks the signature. Change your original and upload it again.

If you’ve lost your original, open the script’s page and choose **Download the original**. It’s saved with `.txt` on the end so it can’t run by accident. Take that off the name before you use it.

## 2.6 What’s recorded

The audit log keeps your name, the script’s name, the ticket number, the result and each download. Brigalow also keeps the script itself, so reviewers and auditors can see exactly what was signed.

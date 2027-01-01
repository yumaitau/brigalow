# User Guide 8 - Review Office macros

## 8.1 Who this is for

Anyone with the **Approver** role. Guide 5 covers approving, rejecting and what to do about mistakes, and all of that works the same way here. This guide covers what’s different.

> **Warning:** Brigalow can’t run a macro to see what it does. **Your reading is the main check,** so take the time you need.

## 8.2 Read the macros

1.  Open the file from **Approvals**.

    ![A workbook waiting for a decision](images/macro-review.png)

    *Figure 1. A workbook waiting for a decision*

2.  Read **What this code can do**. It’s a short list in plain words, and the next section explains it. Choose a place, such as **Reports, line 7**, to jump to it.

3.  Look at **What the checks found**. Start with anything that runs by itself, starts another program or uses the internet.

4.  Look at **Macros in this file**. A *module* is a page of code that can hold several macros. Code can also be behind a workbook, a sheet, a slide, a document or a form.

    ![What the checks found, and every macro in the file](images/macro-findings.png)

    *Figure 2. What the checks found, and every macro in the file*

5.  Read all of **Code**. Line numbers start again for each module, sheet or form, and match the ones in Office’s editor. Plain English text stored in a form is listed under it, because code can use it. Pictures in a form aren’t shown.

    ![The code, with the decision at the bottom of the screen](images/macro-code.png)

    *Figure 3. The code, with the decision at the bottom of the screen*

6.  Choose **Approve these macros** or **Reject these macros**.

If there’s a lot of code, choose **Download the code** and read it in an editor. You get a text file, so nothing in it can run.

> **Danger:** Don’t open the original file on your own computer to see what it does. Its macros haven’t been approved, and some run as soon as the file opens.

## 8.3 What this code can do

This list is near the top of the file’s page. Fixed rules read the code to make it. No AI is involved, and the code never runs. It decides nothing: every macro still needs a person, whatever the list says.

![What the code in a workbook can do](images/macro-words.png)

*Figure 4. What the code in a workbook can do*

| Part | What it means |
|----|----|
| **This list may be incomplete** | Only there if the code hides some of what it does, such as picking a program by a name that it works out as it runs. Look at these lines first, and ask the uploader about them |
| **It can** | The code has something that does this. It doesn’t mean that it will, or that it does it every time |
| **The rules can’t tell** | There’s a sign of something, such as a web address in a message, or a call that could be one of several things. Look at the line to find out |
| **Not recognised, but still possible** | Things to look for yourself. The rules know the usual ways to do them, and didn’t recognise any here. The code could still do them another way. If the code hides something, or uses something that the rules don’t know, there’s no list, and the page says why |
| **What this can’t see** | The same for every file. It’s what no rule can work out from the code alone |

Words in comments and messages don’t count as doing something. If a comment or message mentions something that the rules look for, it can be under **The rules can’t tell**.

### If you own the workbook and don’t read VBA

Use the list to compare the file with what it’s for:

1.  Is there anything under **It can** that this workbook has no reason to do? A budget that sends email may be fine. A budget that starts other programs needs a good answer.
2.  Is anything missing that you know it does? Then the rules didn’t recognise it, and they may have missed more.
3.  Does it say **This list may be incomplete**, or that the code uses something that the rules don’t know? Ask the uploader to explain each line.

**Not recognised, but still possible** isn’t a list of things that the file doesn’t do. Don’t use it to rule anything out.

**Don’t approve a file from the list alone.** It doesn’t know which files get deleted, who gets an email or what’s in your cells. If you can’t read the code, ask somebody who can to read all of it before you decide.

## 8.4 What to look for

| Look for | Why it matters | Ask |
|----|----|----|
| Names such as `Workbook_Open`, `Document_Open` or `AutoExec` | It can run without anyone choosing it | Does it need to run by itself? |
| `Shell`, `WScript.Shell` or PowerShell | It can do anything the person using the file can do | Is the whole command written in the code? |
| A command, file name or web address taken from a cell | Cells aren’t signed. Someone can change one after you approve, and the signature won’t show it | Can it be written in the code instead? |
| Another file, template or workbook | Brigalow hasn’t checked it | What is it, and who looks after it? |
| `Declare`, which calls Windows directly | It’s powerful, and your organisation may block it | Is there an ordinary Office command for this? |
| Outlook, or sending email | It can send information out | Who does it write to, and what does it attach? |
| Deleting or overwriting files | It may not be reversible | Which files, and is there a backup? |
| Long unreadable text, or text spelled out one letter at a time | It may be hiding something | What does this say, in plain words? |
| Code that writes or changes macros | It’s how macro viruses spread | Why does it need to? |

## 8.5 Findings marked Note

These don’t change the result, but some are worth a question.

| The page says | What it means |
|----|----|
| Somebody signed these macros before | Brigalow removes that signature and adds its own |
| Has ActiveX controls | The file has buttons or boxes that can run macros |
| Adds its own buttons to the ribbon | The file adds a tab or buttons to Office that run macros |
| Reads values from another workbook | Some cells link to another file |
| Connects to a database | Check which one, and what it reads or changes |

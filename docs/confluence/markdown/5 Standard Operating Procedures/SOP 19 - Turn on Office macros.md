# SOP 19 - Turn on Office macros

| Procedure |  |
|----|----|
| Purpose | Let people get the macros in Word, Excel and PowerPoint files signed |
| Who | Azure operator, administrator and Windows team |
| When | Your security team agrees. Test site first, then production |
| Time | 1 hour, and a short interruption |

> **Warning:** **We’ve tested this with Office 2024, and partly with Microsoft 365 Apps.** There, Excel files worked, but we couldn’t finish Word and PowerPoint. The test in steps 5 to 7 tells you it works with your version and your settings. Don’t skip it, and don’t go on to production if it fails.

**Before you start.** Set up a test Windows computer. It needs your usual version of Office, the test site’s certificates (*Administrator Guide*, guide 9, step 1) and the Office policies in guide 10. Read guide 8 in the *User Guide* with the people who’ll review macros.

**If your site was installed or last upgraded before 24 December 2026,** upgrade it first with SOP 14. Older versions don’t know about macros and won’t start with this option. The upgrade rebuilds the sandbox image too, so you can skip step 2.

**Turn it on**

1.  Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

2.  Build a new sandbox image. An old one doesn’t know about Office files, so none of them would finish:

    ``` bash
    az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
    ```

3.  In `$W/app-command`, add `--macros` to the end of the command and leave everything else as it is. Then run it:

    ``` bash
    source "$W/app-command"
    ```

4.  Open **Users**. For each submitter who shouldn’t upload Office files, untick **Office files with macros** and choose **Save access**. Anyone who could already upload every type can upload these too, so do this straight away.

    ![Choosing what someone can upload](images/user-types.png)

    *Figure 1. Choosing what someone can upload*

**Test it**

5.  On the test computer, make a workbook with this macro and save it as `.xlsm`. In Excel, press **Alt+F11**, choose **Insert**, then **Module**, and paste:

    ``` vb
    Sub Auto_Open()
        MsgBox "This macro ran"
    End Sub
    ```

6.  Upload it to Brigalow, have a second person approve it, and download the signed copy. Right-click the copy, choose **Properties**, tick **Unblock** and choose **OK**. Otherwise Office opens it in Protected View first.

7.  Do each of these, in order:

    | Do this | You should see |
    |----|----|
    | Open your original | The macro doesn’t run |
    | Open the signed copy | “This macro ran”, with no question about trusting it |
    | Type in a cell of the signed copy, save, close and open it again | “This macro ran” |
    | Change the macro’s message in the signed copy, save, close and open it again | The macro doesn’t run |

    ![A signed workbook’s macro runs. The message in our test was different from yours](images/office-macros-excel-signed.png)

    *Figure 2. A signed workbook’s macro runs. The message in our test was different from yours*

    Repeat this with:

    - a Word file, with the macro named `AutoOpen`. Type in the document instead of a cell
    - a PowerPoint file, with the macro named `Test`. It won’t run by itself, so press **Alt+F8** and run it each time
    - one of your own files, with a form if you use them

    If people use add-ins, also install an unsigned one and restart the program. The add-in shouldn’t load.

**If any result is different,** stop, turn macros off as described below, and tell whoever supports Brigalow for you, without including anything sensitive.

**Move to production**

8.  Repeat steps 1 to 4 on the production site.
9.  Have the Windows team set the Office policies for a few people first. Move on when nothing they need has stopped working.
10. Tell people to unblock each signed copy before they share it, the way you did in step 6.

**Check it worked.** The **Scripts** page accepts Office files with macros, and a signed macro runs on a pilot computer that refuses unsigned ones.

**Keep `--macros` in `app-command` from now on.** A later run without it stops and tells you.

**If it goes wrong.** In `$W/app-command`, replace `--macros` with `--turn-off macros` and run it. If it has `--macro-policy`, take that out too and write `--turn-off macros,macro-policy`. Then take `--turn-off macros` out too, so it isn’t there next time. Nobody can upload new Office files. Ones already waiting can still be approved, so reject those in **Approvals**. People can still download the ones already signed. If Office is stopping work people need, undo the policy for them while you find out why.

**Record.** The change number, the version of Office you tested, the result of each test, and who can upload and review macros.

# SOP 20 - Turn on programs and installers

| Procedure |  |
|----|----|
| Purpose | Let people get programs (`.exe`), libraries (`.dll` and `.ocx`) and installers (`.msi`) signed |
| Who | Azure operator, administrator, a reviewer and the Windows team |
| When | Your security team agrees. Test site first, then production |
| Time | 1 hour, and a short interruption. Rolling out App Control takes longer |

> **Warning:** **Signing programs doesn’t stop unsigned ones.** Only App Control does that. We’ve tested it on Windows Server 2025 and Windows 11, but your policy will be different, so don’t skip steps 5 to 8.

**Before you start**

- Set up a test Windows computer with the test site’s certificates and App Control enforced (*Administrator Guide*, guide 9). The policy has to trust your signing certificate.
- Choose reviewers who can check where software came from. They need a spare computer that isn’t connected to anything important. Read guide 10 in the *User Guide* with them.
- Find a small program and a small installer that your own team made and nobody has signed.
- Check that the database has room. Our template gives it 32 GB, and each program can take up 50 MB. SOP 21 deletes old files.

**If you haven’t upgraded since programs were added on 24 December 2026,** do that first with SOP 14. Older versions won’t start with this option, and the database needs a change. The upgrade rebuilds the sandbox image too, so you can skip step 2.

**Turn it on**

1.  Open a working session (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

2.  Build a new sandbox image. An old one doesn’t know about programs, so none of them would finish:

    ``` bash
    az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
    ```

3.  In `$W/app-command`, add `--programs` to the end of the command and leave everything else as it is, including `--macros` if it’s there. Then run it:

    ``` bash
    source "$W/app-command"
    ```

4.  Open **Users**. For each submitter who shouldn’t upload programs, untick **Programs and installers** and choose **Save access**. Anyone who could already upload every type can upload these too, so do this straight away.

    ![Choosing what someone can upload](images/user-types.png)

    *Figure 1. Choosing what someone can upload*

**Test it**

5.  Upload your program and your installer. Fill in **Where did it come from?** first, because Brigalow won’t accept them without it.

    ![The upload form, with the question about where the file came from](images/program-upload.png)

    *Figure 2. The upload form, with the question about where the file came from*

6.  Have a reviewer open each one, check what it says, choose **download it to test**, try it on the spare computer, and approve it.

7.  Download both signed copies. Right-click each one, choose **Properties**, tick **Unblock** and choose **OK**.

8.  On the test computer, do each of these:

    | Do this | You should see |
    |----|----|
    | Run your original program | Windows blocks it |
    | Run the signed copy | It runs, without asking |
    | Right-click the signed copy, choose **Properties**, then **Digital Signatures** | Your organisation’s name |
    | Run your original installer as an administrator | Windows refuses, and says the system administrator has set policies to prevent it |
    | Run the signed installer as an administrator | Windows shows your organisation’s name and the file’s name, then installs it |

    ![App Control stops the original program](images/windows-lab-app-control-stops-unsigned.png)

    *Figure 3. App Control stops the original program*

    ![Windows refuses the original installer](images/windows-lab-installer-refused.png)

    *Figure 4. Windows refuses the original installer*

    ![Windows names your organisation and the signed installer](images/windows-lab-installer-prompt.png)

    *Figure 5. Windows names your organisation and the signed installer*

    If the signed installer works but the program it installed is blocked, that program wasn’t signed. Get it signed, build the installer again with the signed copy, then get the new installer signed.

**If any result is different,** stop and check the App Control policy and the certificates. If they’re right, turn programs off as described below, and tell whoever supports Brigalow for you, without including anything sensitive.

**Move to production**

9.  Repeat steps 1 to 4 on the production site.
10. Have the Windows team turn on App Control for a few people first, in audit mode and then enforced. Move on when nothing they need has stopped working.

**Each time someone shares a signed program or installer**

11. Use the signed copy from its page in Brigalow, not the original. Check your organisation’s name under **Digital Signatures**.
12. Unblock it, as in step 7. Otherwise Windows 11 can stop it with **Windows protected your PC**, even though it’s signed.
13. Put it in a shared folder that only a few people can change, on a server Windows treats as part of your network (*Administrator Guide*, guide 9).

**Check it worked.** The **Scripts** page asks **Where did it come from?**, and a pilot computer runs a signed program and blocks an unsigned one.

**Keep `--programs` in `app-command` from now on.** A later run without it stops and tells you.

**If it goes wrong.** In `$W/app-command`, replace `--programs` with `--turn-off programs` and run it. If it has `--program-policy`, take that out too and write `--turn-off programs,program-policy`. Then take `--turn-off programs` out too, so it isn’t there next time. Nobody can upload new programs. Ones already waiting can still be approved, so reject those in **Approvals**. People can still download the ones already signed. If App Control is stopping work people need, put it back in audit mode for them while you find out why.

**Record.** The change number, the version of Windows you tested, the result of each test, and who can upload and review programs.

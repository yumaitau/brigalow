# SOP 4 - Deal with a file that shouldn't have been signed

| Procedure |  |
|----|----|
| Purpose | Limit the harm from a signed script, macro, program or installer that turns out to be wrong or malicious |
| Who | Administrator and the security team |
| When | Straight away |
| Time | Depends on how far it has spread |

A signed file keeps working wherever it is, even if you block whoever uploaded it. You have to stop it on the computers. Brigalow can’t withdraw one signed file either, so tell people not to download it.

1.  Open the file’s page. Note its name, who uploaded it, who approved it and when. For a program or installer, note what **The uploader says** too.

    ![A signed script’s page](images/signed.png)

    *Figure 1. A signed script’s page*

2.  In **Audit log**, search for the file’s name to see who downloaded it. Open one of those entries with **Entry** and its number, and note `signed_sha256`. That’s the fingerprint of the file on people’s computers. The one on the file’s page belongs to the unsigned original.

3.  Tell your security team. Ask them to look for that fingerprint on computers. **For an Office file, look for its name as well,** because the fingerprint changes as soon as someone saves the file. **For an installer, look for what it installed too.** Its page lists the files, services and settings.

4.  Look everywhere a signed copy might be:

    - shared folders and people’s **Downloads** folders
    - software deployment tools, and the images you build computers from
    - USB drives, email and backups
    - installers built with the signed program inside

5.  Choose how to stop it:

    | Option | Stops | Side effects |
    |----|----|----|
    | Delete the file where it was shared | Honest use | Copies elsewhere still run |
    | Add a deny rule for that file to App Control | That exact file, everywhere App Control is on. A script may still run, but restricted, so delete it as well. It doesn’t stop Office files | None for other files |
    | Stop trusting the signing certificate (SOP 9) | Everything signed with that key. Programs and installers stop only where App Control is on | Every other signed file stops too |

    **For an installer, add a deny rule for each program it installs as well.** Blocking the installer only stops new installs, so uninstall it wherever it’s already on.

    We haven’t tested deny rules with files Brigalow signed. Try yours on one computer first.

6.  If a malicious program or installer has already run on a computer, treat that computer as compromised. Stopping the file doesn’t undo what it did.

7.  Work out how it got through. If a reviewer missed it, talk about what to look for. If the checks missed it, report it to the Brigalow project without including anything sensitive.

**Check it worked.** The file no longer runs on a test computer that has the change.

**Record.** An incident report with the file’s `signed_sha256`, where it came from, the people involved, the computers affected, and what was done.

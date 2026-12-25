# Administrator Guide 9 - Roll signing out to Windows

Getting files signed doesn’t stop unsigned ones. Windows does that, once you turn it on. What you turn on depends on the kind of file:

| To stop unsigned or altered | Use |
|----|----|
| PowerShell scripts | `AllSigned`, set by Group Policy, and App Control as well |
| Programs, libraries and installers | App Control. Nothing else here does it |
| Office macros | Office’s own settings, in guide 10 |

> **Warning:** **Windows doesn’t check a program’s signature by itself.** In our test without App Control, an unsigned program ran, and so did a signed one that we’d altered. If you sign programs, plan to use App Control.

![Getting your certificate onto computers](images/windows-setup.png)

*Figure 1. Getting your certificate onto computers*

![Turning on enforcement safely](images/rollout.png)

*Figure 2. Turning on enforcement safely*

## 9.1 Before you start. Find out what you have

`Get-SigningReport.ps1` goes through a folder or file share and lists every script and Office file with macros, and whether each one is signed. It only reads files, and never changes or sends one. It’s in the repository, in `scripts/windows`.

1.  Use a computer that already has your signing certificate (step 1), signed in as someone who can read every folder. The file server itself is about three times faster.

2.  In PowerShell, run it on your share. Use your own addresses:

    ``` powershell
    .\Get-SigningReport.ps1 -Path \\files\scripts -BatchFolder D:\ToSign
    ```

    ![The report running on a file share](images/signing-report-report-console.png)

    *Figure 3. The report running on a file share*

3.  Open the report in Excel. It says what’s wrong with each file and what to do.

    ![The report, sorted into columns](images/signing-report-report-grid.png)

    *Figure 4. The report, sorted into columns*

4.  Look at **Changed after signing** first. Someone edited those files after they were approved.

5.  Send the copies in `D:\ToSign` to Brigalow, one batch at a time. Each batch has up to 1,000 files, in the folders they came from. The *User Guide*, guide 12, shows how to send a folder.

6.  Copy the signed files over the originals, then run the report again.

Leave out `-BatchFolder` if you only want the report. Add `-Programs` to check programs and installers too. `docs/guides/signing-report.md` in the repository explains every result.

## 9.2 Step 1. Send out the certificates

| Certificate | Windows store |
|----|----|
| Your certificate authority’s root | Trusted Root Certification Authorities |
| Any issuing authority between the two | Intermediate Certification Authorities |
| The script signing certificate | Trusted Publishers |

The same signing certificate covers scripts, macros, programs and installers. Use the *Local Computer* stores, not a single user’s.

- **Group Policy:** Computer Configuration, Policies, Windows Settings, Security Settings, Public Key Policies. Right-click the store and choose **Import**.
- **Intune:** a *Trusted certificate* profile for the root and issuing certificates. Trusted Publishers needs a custom profile with the setting below.

```text
OMA-URI:   ./Device/Vendor/MSFT/RootCATrustedCertificates/TrustedPublisher/<thumbprint>/EncodedCertificate
Data type: String
Value:     the certificate in Base64, on one line
```

![The signing certificate under Trusted Publishers, in Group Policy](images/group-policy-gp-trusted-publishers.png)

*Figure 5. The signing certificate under Trusted Publishers, in Group Policy*

Check one computer with a signed script:

``` powershell
Get-AuthenticodeSignature .\Any-Signed-Script.ps1 | Format-List Status, SignerCertificate
```

It should say `Valid`, which means the root arrived:

![A signed script on Windows 11, with the root sent by Group Policy](images/group-policy-certificate-arrived.png)

*Figure 6. A signed script on Windows 11, with the root sent by Group Policy*

Now run the script. If Windows asks whether to trust the publisher, the signing certificate isn’t under *Trusted Publishers* on that computer yet.

## 9.3 Step 2. Sign what you already use

List your scripts before you turn anything on: login scripts, scheduled tasks, monitoring agents, deployment tools and anything in shared folders. Upload each one, or replace it. For a lot of them, see *Let someone send thousands of files* in guide 12.

App Control covers programs and installers too, so list those as well. Get the ones your own teams made signed (guide 11).

Software its maker has already signed doesn’t need your signature, and Brigalow refuses it. If you trust the maker, add them to your App Control policy. For their scripts, add their certificate to Trusted Publishers as well.

## 9.4 Step 3. Watch first

Turn on App Control in audit mode. Nothing is stopped, but Windows records what would have been. `docs/proof/app-control/README.md` in the repository shows how we built our test policy. Yours needs its own design, including the block rules Microsoft recommends.

- Look in Event Viewer under **Applications and Services Logs, Microsoft, Windows, AppLocker, MSI and Script**. Event 8028 is a script that wouldn’t have passed. Windows Server Core doesn’t have this log.
- Programs are recorded under **CodeIntegrity, Operational**. Event 3076 is one that would have been blocked. Once App Control is enforced, event 3077 is one that was.

![Event 3076. The program ran, but App Control would have blocked it](images/group-policy-event-3076.png)

*Figure 7. Event 3076. The program ran, but App Control would have blocked it*

![Event 8028, for a script](images/group-policy-event-8028.png)

*Figure 8. Event 8028, for a script*

Leave it on long enough to cover month-end and other occasional jobs.

## 9.5 Step 4. Pilot

Choose a few computers whose owners will tell you quickly if something breaks. Put them in an organisational unit (OU) of their own in Active Directory, and link the policies to it, so the settings reach nobody else:

![Three policies linked to an OU called Pilot computers](images/group-policy-gp-pilot-computers.png)

*Figure 9. Three policies linked to an OU called Pilot computers*

For those computers:

1.  Set the PowerShell execution policy to `AllSigned` with Group Policy, not on each computer. The setting is **Turn on Script Execution**, under Administrative Templates, Windows Components, Windows PowerShell. Choose **Allow only signed scripts**.
2.  **If they have PowerShell 7, set that too.** It ignores the setting in step 1. See *PowerShell 7 needs its own setting*, below.
3.  Switch App Control from audit to enforced.
4.  If they open files from a file server, set that up too. See *Share signed files*, at the end of this guide.

![Turn on Script Execution, set to allow only signed scripts](images/group-policy-gp-script-execution.png)

*Figure 10. Turn on Script Execution, set to allow only signed scripts*

To check that it’s reached a computer, run `Get-ExecutionPolicy -List` there. **MachinePolicy** should say `AllSigned`:

![The policy has reached a Windows 11 computer](images/group-policy-policy-arrived.png)

*Figure 11. The policy has reached a Windows 11 computer*

**Why Group Policy matters.** Anyone can add `-ExecutionPolicy Bypass` to a command. In our tests, that got an unsigned script past `AllSigned` when the setting was made on the computer itself. When Group Policy made it, Windows refused the script.

**Why not `RemoteSigned`?** It lets unsigned scripts run unless Windows thinks they came from somewhere else, and it mostly goes by the download mark. Anyone can clear that. In our test, an unsigned script then ran.

If you use Azure Artifact Signing instead of your own key, use App Control only. Its certificate changes about once a day, which `AllSigned` can’t follow.

This is what happened in our test:

| Someone tries to | With `AllSigned` by Group Policy | With App Control as well |
|----|----|----|
| Run an unsigned or altered script | Refused | Refused |
| Do that with `-ExecutionPolicy Bypass` | Refused | Refused |
| Pipe a script’s text into PowerShell | **Runs, with full freedom** | Runs, but restricted |
| Run an unsigned or altered program | **Runs** | Blocked |
| Install an unsigned or altered installer | Not covered. `AllSigned` is only for scripts | Refused, with error 1625 |

![App Control stops an unsigned program](images/windows-lab-app-control-stops-unsigned.png)

*Figure 12. App Control stops an unsigned program*

> **Note:** We tested on Windows Server 2025 and Windows 11 Enterprise 25H2, and loaded the App Control policy on each computer ourselves. We haven’t tested sending App Control out by Group Policy or Intune, so your pilot has to cover that.

### PowerShell 7 needs its own setting

> **Warning:** **PowerShell 7 ignores the Windows PowerShell setting.** In our test on Windows 11, it ran unsigned and altered scripts until we set its own.

1.  On one computer with PowerShell 7, open **PowerShell 7** as an administrator. In it, run `InstallPSCorePolicyDefinitions.ps1` from `C:\Program Files\PowerShell\7`. This adds its settings to Group Policy. The script doesn’t work in Windows PowerShell. If you keep your policy templates in a central store, copy them there.

2.  In Group Policy, under Administrative Templates, **PowerShell Core**, open **Turn on Script Execution**. Choose **Use Windows PowerShell Policy setting**, so there’s only one setting to look after.

    ![PowerShell 7’s own setting, told to follow the usual one](images/group-policy-gp-powershell-7.png)

    *Figure 13. PowerShell 7’s own setting, told to follow the usual one*

3.  Add Microsoft’s PowerShell certificates to *Trusted Publishers*. PowerShell 7’s own files are signed, and `AllSigned` asks about their publisher too. `docs/proof/windows-11/README.md` in the repository has a script that collects them. Do this again when you update PowerShell 7.

4.  Check with a signed script and an unsigned one.

![PowerShell 7.6 with its own policy. The signed script runs, and the unsigned one doesn’t](images/windows-11-powershell-76.png)

*Figure 14. PowerShell 7.6 with its own policy. The signed script runs, and the unsigned one doesn’t*

**Use PowerShell 7.6, not 7.7.1.** With `AllSigned` on, 7.7.1 refused every script for ordinary users, signed or not. It says “AuthorizationManager check failed”. This looks like a fault in that version, so check whether a newer one fixes it.

## 9.6 Step 5. Widen it

Go group by group. Move on only when nothing that people need has been stopped. Keep a way back: know how to remove the policy from one computer quickly.

## 9.7 Share signed files

Do these before people open signed files from a file server.

### Tell Windows the server is on your own network

Otherwise, it warns about every program there and doesn’t say who signed it. In Group Policy, turn on **Intranet Sites: Include all network paths (UNCs)**. It’s under Administrative Templates, Windows Components, Internet Explorer, Internet Control Panel, Security Page. On Windows Server, Enhanced Security mode ignored this setting until we turned that mode off.

![The setting for file servers on your own network](images/group-policy-gp-intranet.png)

*Figure 15. The setting for file servers on your own network*

### Let only a few people change the shared folder

Without App Control, Windows still runs a signed program after someone has altered it.

### Clear the download mark on each program, installer and Office file

Windows marks anything that’s downloaded, and the mark goes with the file to a shared folder. Until it’s cleared, Windows 11 can stop the program with **Windows protected your PC**, even though it’s signed. Windows Server asks before it runs, and Office opens files in Protected View. Signed scripts run with the mark on.

If you try this yourself, use another computer or a file from a zip. Once you choose **Keep anyway** in Microsoft Edge, Windows lets that copy open without asking.

1.  Right-click the signed copy and choose **Properties**.
2.  Tick **Unblock** and choose **OK**.

![Clearing the download mark](images/windows-lab-clear-download-mark.png)

*Figure 16. Clearing the download mark*

For many files at once, use PowerShell:

``` powershell
Get-ChildItem .\Signed -File | Unblock-File
```

### Stop Edge questioning scripts from Brigalow

Microsoft Edge asks people whether to keep every script they download, signed or not. If you’d rather it didn’t for Brigalow, turn on **Disable download file type extension-based warnings for specified file types on domains**, under Administrative Templates, Microsoft Edge. List only Brigalow’s address:

```text
[{"file_extension":"ps1","domains":["https://brigalow.example.com"]},{"file_extension":"psm1","domains":["https://brigalow.example.com"]},{"file_extension":"psd1","domains":["https://brigalow.example.com"]}]
```

The box in Group Policy takes only one line. If this page has wrapped the text, join it into one line before you paste it.

![Edge’s setting in Group Policy](images/group-policy-gp-edge.png)

*Figure 17. Edge’s setting in Group Policy*

This worked in our test. It doesn’t change the warning for programs and installers, which comes from Microsoft Defender SmartScreen.

### Close an old gap in how Windows checks programs

Windows still says `Valid` when someone adds data inside a program’s signature. That can’t change the program’s own code, but it isn’t the file you signed. Microsoft has a [setting that closes the gap](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2014/2915720), called `EnableCertPaddingCheck`. Everything Brigalow signed still passed with it on. It can make other makers’ programs look unsigned, so try it on a few computers first. `docs/proof/downloads-and-changes` in the repository has the commands.

### What an administrator sees

When they run a signed installer, Windows names your organisation and the file:

![Windows shows who signed an installer, and its name](images/windows-lab-installer-prompt.png)

*Figure 18. Windows shows who signed an installer, and its name*

# Administrator Guide 10 - Office macros

Brigalow can sign the macros in Word, Excel and PowerPoint files. It’s off until you turn it on.

> **Warning:** **Test it with your own version of Office before you rely on it.** Signed files worked in Excel, Word and PowerPoint 2024 with the macro settings in this guide, and in Excel in Microsoft 365 Apps. We haven’t finished testing Word and PowerPoint in Microsoft 365 Apps, or tested older versions. SOP 19 has the test.

## 10.1 How it differs from scripts

|  | PowerShell scripts | Office macros |
|----|----|----|
| **Who decides** | Harmless ones are signed automatically | A person, unless the checks block it |
| **Sandbox** | Runs the script | Scans the file for malware. It can’t run macros |
| **What’s signed** | The whole script | The macros and forms. Not cells, text or pictures |
| **What makes computers insist on it** | `AllSigned` and App Control | Office’s own macro settings |
| **What it needs** | Windows PowerShell or PowerShell 7 | Word, Excel or PowerPoint on Windows, updated since about March 2021 |

Expect more work for reviewers. Choose some who can read VBA, the language macros are written in.

## 10.2 Turn it on

Your Azure operator adds `--macros` to the deployment command and restarts Brigalow. SOP 19 has the steps, including a test and a way back.

**Keep `--macros` in the command from then on.** A later run without it stops and changes nothing. To turn it off, take it out and add `--turn-off macros` once. That stops new uploads, but people can still download files that are already signed.

## 10.3 Choose who can upload Office files

![The types of file one person can upload](images/user-types.png)

*Figure 1. The types of file one person can upload*

> **Note:** **When you turn macros on, anyone who can already upload every type of file can upload Office files too.** People you’ve limited to certain types can’t, until you tick the new box.

1.  Open **Users** and choose the person’s name.
2.  Under **What they can upload**, tick or untick **Office files with macros**.
3.  Choose **Save access**. They’re signed out, and the change applies when they sign in again.

## 10.4 Set up Office to insist on signatures

Signing macros doesn’t stop unsigned ones. Office does that, once you set these policies. They need the current Office policy templates, and Microsoft says they don’t work with Microsoft 365 Apps for business.

| Policy | Set it to | What it does |
|----|----|----|
| **VBA Macro Notification Settings**. In Excel, it’s **Macro Notification Settings** | **Disable all except digitally signed macros**, and tick **Require macros to be signed by a trusted publisher** | Runs only macros signed with a certificate you’ve put on the computer |
| The same policy | Tick **Block certificates from trusted publishers that are only installed in the current user certificate store** | Stops people trusting publishers for themselves |
| **Only trust VBA macros that use V3 signatures** | **Enabled**, once nothing you need has an older signature | Ignores the older, weaker signatures. Brigalow makes only V3 |
| **Block macros from running in Office files from the Internet** | **Enabled** | Stops unsigned macros in downloads and email attachments |
| **Require that application add-ins are signed by Trusted Publisher** | **Enabled**, once you know which add-ins people use | Stops unsigned add-ins that load when a program starts |

They’re under **User Configuration, Policies, Administrative Templates**. The V3 policy is in **Microsoft Office 2016, Security Settings, Trust Center**. The others are set for each program, such as **Microsoft Word 2016, Word Options, Security, Trust Center**. The names say 2016 for newer versions too.

![Excel’s policies in Group Policy, with three turned on](images/group-policy-gp-excel-trust-center.png)

*Figure 2. Excel’s policies in Group Policy, with three turned on*

![Macro Notification Settings for Excel](images/group-policy-gp-macro-settings.png)

*Figure 3. Macro Notification Settings for Excel*

![The policy for V3 signatures](images/group-policy-gp-v3.png)

*Figure 4. The policy for V3 signatures*

> **Warning:** **Don’t leave out the add-in policy.** The macro policies don’t cover add-ins that are already installed. In our test on Windows 11, Excel and PowerPoint ran unsigned ones until we turned it on. It covers other makers’ add-ins too, so try it with a few people first.

When Office refuses a macro, the file still opens. Excel may show a yellow bar that says macros have been disabled:

![Excel refuses a macro that was swapped after signing](images/office-macros-excel-swapped.png)

*Figure 5. Excel refuses a macro that was swapped after signing*

For people who don’t need macros at all, choose **Disable all without notification** instead. In Excel, these choices say *VBA* where the others say *all*.

**The certificate is the same one scripts use.** If you’ve followed guide 9, it’s already in *Trusted Publishers*. If not, do step 1 there first. Trusting it covers everything signed with it: scripts, macros, programs and installers.

> **Danger:** **Never choose Enable all macros,** not even for testing on a normal computer. Office then stops checking signatures. In our test, Office 2024 ran hidden code that someone could add to a signed file. With signatures checked, it ignored that code and ran only what was signed.

## 10.5 Things that catch people out

| What happens | Why | What to do |
|----|----|----|
| A signed Excel add-in (`.xlam`) is blocked | Excel blocks add-ins marked as coming from the internet, even signed ones | Give them out from a folder you’ve made a *Trusted Location* that only administrators can change |
| A signed macro that calls Windows directly doesn’t work | Some organisations block that for every macro, and ASD asks for it at Essential Eight levels 2 and 3 | Ask the author to use an ordinary Office command |
| A signed file opens in Protected View, or a form that shows as it opens gives an error | The file still has its download mark | Clear the mark before you share it. See *Share signed files* in guide 9 |
| An add-in stops loading | You turned on the add-in policy, and it isn’t signed by a publisher the computer trusts | If your team wrote it, upload it to Brigalow. If not, ask its maker for a signed one, and trust their certificate if you’re happy to |
| An old signed macro stops working | You turned on the V3 policy, and it has an older signature | Upload it to Brigalow and use the new copy |
| Someone edits a macro in the signed copy | That removes the signature | They change their own copy and upload it again |

These settings come from Microsoft’s guides to [macros from the internet](https://learn.microsoft.com/microsoft-365-apps/security/internet-macros-blocked), [trusted publishers](https://learn.microsoft.com/microsoft-365-apps/security/trusted-publisher) and [V3 signatures](https://support.microsoft.com/topic/2b8b3cae-ad64-4b4b-aa85-c4a98ca6da87). Check them for changes before you roll this out.

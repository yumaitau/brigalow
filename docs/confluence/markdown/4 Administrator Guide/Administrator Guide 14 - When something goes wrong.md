# Administrator Guide 14 - When something goes wrong

## 14.1 A signed script won’t run on a computer

For the help desk. You need the computer, or someone at it, and the script’s path. You don’t need an account in Brigalow for steps 1 to 3.

1.  **Get the whole message,** as text or a picture. “It won’t run” isn’t enough to go on.

2.  On that computer, in the same version of PowerShell they used, run these three lines with the script’s path:

    ``` powershell
    $s = Get-AuthenticodeSignature "C:\Scripts\Restart-Spooler.ps1"
    $s | Format-List Status, StatusMessage; $s.SignerCertificate | Format-List Subject, Issuer, SerialNumber, NotAfter
    Get-ExecutionPolicy -List
    ```

3.  Find the cause:

    | Status | What Windows says when it runs | Cause | Who fixes it, and how |
    |----|----|----|----|
    | Valid | “running scripts is disabled on this system” | No script runs on this computer. **`Get-ExecutionPolicy -List` shows `Restricted`,** or `Undefined` on every line | Windows team: set `AllSigned` with Group Policy (guide 9). Downloading the script again won’t help |
    | Valid | It asks whether to trust the publisher. In a scheduled task or a remote session nobody can answer, so it stops | The certificate isn’t in *Trusted Publishers* on this computer | Windows team: add it with Group Policy (guide 9). Check that the policy reaches this computer: `gpresult /r` |
    | Valid, but **Subject** isn’t your organisation’s | It asks about a publisher nobody knows | **Somebody else signed it.** Compare **SerialNumber** with the key’s page in Brigalow, which puts colons in it | Don’t run it. Security team |
    | Valid | “is not digitally signed”, but **it names another file** | The script loads a second file, which isn’t signed. The path in the message is the one to check | The author: get that file signed too, and keep both together. Then run the three lines on it |
    | UnknownError | “not within its validity period” | The certificate has ended, and the script has no timestamp. It worked until that day | The author: upload the original again. Whoever runs Brigalow: turn timestamps on (*Azure Deployment Guide*), or it happens again with the next certificate |
    | UnknownError | “terminated in a root certificate which is not trusted by the trust provider” | This computer doesn’t trust the authority that issued the certificate | Windows team: add the root certificate with Group Policy (guide 9) |
    | HashMismatch | “might have been changed by an unauthorized user or process” | It changed after it was signed. Usually an editor, Git or a chat did it. It could also be tampering | Get a new copy from Brigalow. If nobody can say what changed it, tell the security team |
    | NotSigned | “is not digitally signed” | It’s the original, or something took the signature off | Get the signed copy from Brigalow |
    | NotTrusted | “explicitly not trusted on your system” | Your organisation has stopped trusting that certificate, on purpose | Don’t run it. Ask the author for a newly signed copy, and tell the security team where this one was |
    | Valid | “Access is denied”, or an error from inside the script | The signature isn’t the problem | The script’s author, or whoever manages the server |

4.  **If it came by email or chat,** start again with a copy from Brigalow. Email systems often block `.ps1` files, people rename them to get round that, and a chat can change quotes, dashes and line endings. Renaming a file doesn’t break its signature, but pasting its text into a new file does.

5.  **To find out whether Brigalow really signed this exact file,** work out its fingerprint with `Get-FileHash`, and have an auditor or administrator search for it in **Signed files**. *Prove who approved one file*, in guide 5, has the steps. **It also shows whether the computer has an old version:** the file’s page then says **A newer file with this name has been signed**. Windows can’t tell you that, because the old one’s signature is still good.

**It works in one PowerShell and not the other?** Windows PowerShell 5.1 and PowerShell 7 each have a setting of their own (guide 9). PowerShell 7.7 also has a fault that says “AuthorizationManager check failed”.

> **Danger:** **Never fix this with `Set-ExecutionPolicy` or `-ExecutionPolicy Bypass`.** That lets every unsigned script run, not just this one. If Group Policy sets it, neither does anything, and you’ll have lost time.

## 14.2 Problems with Brigalow itself

| What you see | Likely cause | What to do |
|----|----|----|
| The page won’t load, or says access is denied | The person’s network isn’t on the allow list | Add the range (SOP 6) |
| Microsoft says the reply address doesn’t match | The app registration’s address is wrong | Compare it with the *Azure Deployment Guide*, section 6 |
| People see files of another team, or have lost a team’s files | Their roles for the whole organisation, and in projects | The table at the end of guide 15 |
| **You don’t have access yet** | No role | Give them one, or add them to a group |
| Someone in the right group has no roles | They joined after signing in. Or they’re in more than about 200 groups, and Entra ID didn’t list them. Their page on **Users** says if that’s why | Ask them to sign in again. If that doesn’t help, give the role on the **Users** page |
| The members of a policy’s directory group can’t approve | They haven’t signed in since the policy was made, they don’t have the Approver role, or Entra ID doesn’t send that group | The table under *Use directory groups as approvers* in guide 3 |
| Every build stops, and says it’s **set up for a signing policy that uploads don’t use now** | The signing key was replaced, and the build still has its old API token, or its old policy in `pipelines.json` | Steps 10 and 11 of SOP 8 |
| Every build from one GitHub or GitLab repository is refused, and the **Audit log** says that **nothing protects its branch or tag** | Somebody took the branch’s protection away, or it never had any and the rule asks for it now | Protect it again, and find out who changed it. Guide 12 has what to do if it can’t be protected |
| **Overview** says that **messages to your other system haven’t arrived** | The system that your webhook tells about requests is off, slow, or has a new certificate. Files are still signed | Tell whoever runs your server. Brigalow tries each message again for a day, and sends what waits once that system answers. After that, search the **Audit log** for `notification.failed` to see what it missed. `docs/guides/webhooks.md` has each reason |
| **Couldn’t finish**, once | A sandbox didn’t start | Ask them to upload it again |
| **Couldn’t finish**, every time | Sandboxes can’t start. The registry, network or Azure quota may have changed | Look at the sandbox resource group, whose name ends in `-sandbox`. On Azure, search the workspace’s `ContainerAppConsoleLogs` for “checks couldn’t finish”. Each entry has a short code that says which part failed |
| **What was waiting to be signed no longer matched what was uploaded and approved** | Someone may have changed Brigalow’s database. Nothing was signed | SOP 24, straight away |
| **The timestamp service sent an answer that couldn’t be trusted**, every time | The service now signs with another certificate, or the one Brigalow was given has expired | Check with the service that the change is real. Then replace `signer.pem`, and `root.pem` if that changed too, and run `app-command` again (*Azure Deployment Guide*, **Add timestamps**). If the change isn’t real, take that service out and tell your security team |
| The **Audit log** says that a timestamp service **sent an answer that couldn’t be trusted**, but files are still signed | The same. Another service gave the timestamp | Do the same, and soon. You’re relying on the other service |
| **The timestamp service isn’t available**, or **The signing service didn’t respond** | The service is busy, or the site can’t reach it. Or someone turned timestamps off with `--turn-off tsa` | If the page says **Waiting to sign**, nothing. Brigalow keeps trying for 24 hours, and signs the file by itself. If this lasts more than an hour, check the service, the network and `app-command`. With more than one service, none of them answers. With only one, name a second (*Azure Deployment Guide*, **Add timestamps**). If the page says **Couldn’t finish**, 24 hours have gone. Upload the file again once the service is back, and it needs approving again |
| Everything needs review | That’s normal for scripts that change things, and for all Office files, programs and installers | Read guide 3 in the *User Guide* |
| Uploads stay on **Checking** longer than usual | A program or installer is being checked, and each one is checked alone | Wait. The others start when it’s finished |
| Every Office file or program **couldn’t finish**, but scripts are fine | The sandbox image is too old to know about them | Rebuild it with SOP 12 |
| Brigalow says signing Office macros or programs **isn’t turned on**, but it was | Someone turned it off with `--turn-off` | Put `--macros` or `--programs` back in `app-command` and run it (SOP 19 or 20) |
| Office says a signed file’s macros are blocked | It’s the original and not the signed copy, the certificate isn’t in *Trusted Publishers*, or Office is too old | See guide 10, then repeat the test in SOP 19 |
| An unsigned or altered program still runs | App Control isn’t enforced on that computer | See guide 9 |
| Unsigned scripts still run in PowerShell 7 | It ignores the Windows PowerShell setting | See *PowerShell 7 needs its own setting* in guide 9 |
| PowerShell 7.7 says “AuthorizationManager check failed” | A fault in that version. It refuses signed scripts too | Use PowerShell 7.6 |
| A signed script is refused, and its status is `NotSigned` or `HashMismatch` | It was saved from an editor or went through Git, which changed its line endings | Download the signed copy again. See *What breaks a signature* in the *User Guide*, guide 6 |
| Windows 11 says **Windows protected your PC** about a signed program | It still has its download mark | Clear it. See *Share signed files* in guide 9 |
| A signed copy can’t be downloaded, and its page says it was deleted | It was older than your **Retention** period | Ask for the original and upload it again |
| A program won’t run, or an installer fails with error 1625 | App Control doesn’t trust it. It may be the original and not the signed copy, or changed since it was signed | Download the signed copy again. If that fails too, check that your policy trusts the certificate |
| Windows asks before running a signed program, or doesn’t say who signed it | The file still has its download mark, or Windows doesn’t treat the file server as part of your network | See *Share signed files* in guide 9 |
| One signed file can’t be downloaded, and it says **Now blocked** | A threat list has named it, a daily check found something harmful, or someone stopped it. Its page says which | SOP 17 |
| No signed files can be downloaded, and their pages say downloads **have stopped** | The key that signed them has been disabled | SOP 9 |
| **Scripts** or **Folders** says **Nothing can be signed right now** (or **Some files can’t be signed right now**) | A signing key uploads use has been turned off, or its certificate has expired. The page says which. An active key can’t be given a new certificate | Replace the key (SOP 8 from step 3) |
| **Scripts** or **Folders** says that files **can’t be signed here yet**, and uploads are refused | The project’s key or policies aren’t there yet, or a policy has another name than the one in the settings | **Policies** says which project and what’s missing. Guide 15 has the steps |
| A key is **Off where it’s kept** on **Keys**, and files of one project wait | Somebody turned it off in the vault, or deleted it there | See *A key that’s off in the vault* below |
| **Not getting through** on the SIEM page | An expired token, a changed address or an untrusted certificate | SOP 11 |
| **Not getting through** on the Email page, or **Can’t update** on Threat lists | A changed permission, password or address | SOP 16 |
| Several warnings in the log within seconds, each with **the database didn’t answer** | The database restarted, often because Azure was updating it. People see **Brigalow isn’t available just now** meanwhile | Nothing, if it stops within a few minutes. Brigalow carries on by itself. If it doesn’t, look at the database in the Azure portal |
| Nothing gets signed, and the log says **the HSM didn’t accept the login, so Brigalow has stopped trying** | The PIN was changed, has ended or is locked. Brigalow stopped after one try, so that it doesn’t lock the account | Put the right PIN in first, then restart Brigalow. See below |
| Nothing gets signed, and the log says **the HSM didn’t accept several logins in a row** | The HSM didn’t say why. It may have been away for a long time, or the PIN may be wrong | Stop Brigalow. Check the HSM and the PIN, then start it. See below |
| The whole site is unavailable | Look at `/healthz`. It checks the database and the vault. From version 1.98, the vault alone doesn’t close the site unless it also restarts | See below |

## 14.3 Check the site’s health

``` bash
curl https://<your Brigalow address>/healthz
```

| Answer | What it means |
|----|----|
| `"status":"ok"` | The database and the signing key both answer |
| `"keys_off": 1` beside that | The site works, and one project’s key is off in the vault. The number is how many. It’s only there when there are any, so have your monitoring look for it |
| `"status":"unavailable"` | One of them doesn’t. If `/livez` still answers, Brigalow itself is running |

Common causes are a stopped database, a key turned off in the vault, or a change to the managed identity’s permissions. Another is a database password that was changed in only one place: the log then says **database startup failed** and **it refused**. Run `deploy --stage passwords && source "$W/app-command"`, which sets it in both (SOP 18).

**If the signing key can’t be used,** this address says so in under a minute, so have your monitoring watch it. Nothing is signed meanwhile. The site stays open, so people can sign in, upload, read, stop files and turn the key off. **It can’t start without the vault, though.** If Azure restarts it in that time, the site is away until the vault answers, and then starts by itself. We’ve tried this with a stand-in for the vault, not by taking a real one away. A file that’s approved in that time says **Waiting to sign**, and Brigalow signs it by itself once the key works again. After 24 hours it says **Couldn’t finish**, and then it has to be uploaded and approved again. It’s the same if someone turned the key off in the vault: the file is signed if they turn it back on within 24 hours. To stop that, turn the key off in Brigalow too.

### A key that’s off in the vault

If several projects have keys and somebody turns one of them off in the vault, or deletes it there, **only that project stops.** The site stays open, and starts again after a restart or an upgrade. Nothing is ever signed with another project’s key instead.

| Who | What they see |
|----|----|
| People in that project | **Files have to wait before they’re signed**, on **Scripts** and **Folders**. They can still upload, and their files are checked and reviewed as usual |
| Administrators and key custodians | **Off where it’s kept** beside the key on **Keys**, a message on **Overview**, **Keys** and **Policies**, and an email if email is set up |
| People in other projects | Nothing. People who only have roles in projects never get the email either |
| Whoever runs the server | `"keys_off"` in the answer from `/healthz`, and **this key is off in the vault** in the log, with the key’s name and its project. If the key isn’t there at all, the log says that somebody deleted it or that its name in the settings is wrong |

Brigalow notices when it starts, when it next needs the key, or when `/healthz` gets to it. If your monitoring opens that address every minute, it gets to one key each time, so ten keys take about ten minutes. Once it notices, administrators and key custodians get one email naming the key and its project, with no extra setting needed. It doesn’t repeat while the key stays off, even after a restart. If the key is turned back on and later off again, they get another email. If it comes back on or is disabled in Brigalow while email is down, the waiting email isn’t sent. On an upgrade, any active key already off in the vault triggers the email once email is on.

- **If it was a mistake,** turn it on again in the vault. You don’t have to restart anything. Brigalow asks again within a minute, and signs what waits within about ten. Files that have waited for 24 hours say **Couldn’t finish**, and have to be sent again.
- **If it was on purpose,** choose **Disable key** in Brigalow too. Then the files that wait are closed, and nobody can download what it signed. Replace it with SOP 8. **If no other project has a key, have it turned on again in the vault first, and leave it on until step 12 of SOP 8 has disconnected it.** Brigalow can’t start again while it’s off.

**Limits.** Brigalow only emails once it has checked the vault, so keep monitoring `/healthz` (`keys_off`) as well if a team uploads rarely. If email itself isn’t working, the **Email** page says why and **Overview**, **Keys** and **Policies** still show the warning.

**Brigalow is as strict as before about everything else.** It doesn’t start if only one project has keys and one of them is off, if no other project has a key that signs files, if a key is the wrong kind, if the vault has the key and not the version in the settings, or if the vault doesn’t answer. A key for tests doesn’t count, on or off. If it couldn’t start again, `/healthz` says `unavailable` while it still runs, so you hear before the next restart. We’ve tried this with a stand-in for the vault, and not in Azure.

**With your own HSM,** Brigalow connects again by itself after the HSM restarts or the network breaks. That can take a few seconds after the HSM is back, and files that wait are signed within ten minutes. Sometimes **a person is needed: if the HSM refuses the PIN, or doesn’t say why it didn’t accept five logins in a row.** For a refused PIN, Brigalow tries it once and then stops, because more tries could lock the account. The log then says **the HSM didn’t accept the login, so Brigalow has stopped trying**. Ask whoever runs the HSM what happened to the PIN, put the right one in the server’s settings, and restart Brigalow after that and not before. When nobody knows why the logins failed, check the HSM first and then the PIN. **Stop Brigalow before anybody changes the PIN,** so that it never tries the old one. We’ve tried this with a software HSM, and not with any maker’s.

If someone removed Brigalow’s permission to the key, `deploy --stage azure` puts it back (*Azure Deployment Guide*, section 5). If the database has stopped or is damaged, see SOP 15.

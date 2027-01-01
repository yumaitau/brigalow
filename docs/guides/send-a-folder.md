# Send a folder without a browser

`Send-ForSigning.ps1` sends a folder of scripts and Office files to Brigalow, waits for the checks, and saves the signed copies. Use it when there are too many files for the website, or to sign the same folder every night.

It follows the same rules as the website. Every file is decided by itself, and risky ones wait for a person.

## Before you start

You need:

- **A Windows computer that can reach Brigalow,** with Windows PowerShell 5.1 or PowerShell 7.
- **[The script](../../scripts/windows/Send-ForSigning.ps1).** If the computer only runs signed scripts, get it signed in Brigalow first. A reviewer has to approve it, because it saves files.
- **The IDs of your organisation and project,** from your administrator.
- **A way to sign in:**

| | As yourself | With an API token |
| --- | --- | --- |
| Best for | A person sending a folder now and then | A scheduled task |
| What you need | The [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli-windows), and the ID of Brigalow's app in Microsoft Entra | A token from an administrator, who [creates it](../confluence/markdown/4%20Administrator%20Guide/Administrator%20Guide%2012%20-%20Build%20pipelines.md#1210-create-an-api-token) |
| Passwords to look after | None | One, for up to 30 days |
| Whose folder it is | Yours. You can open it on the website, and you get the usual emails | The token's. Only that project's reviewers and auditors, organisation-wide reviewers and auditors, and administrators can open it |

Take any passwords out of the files first. Your project's reviewers and auditors, organisation-wide reviewers and auditors, and administrators can read what you send.

## Send it

**As yourself,** sign in to the Azure CLI first, with the ID of Brigalow's app:

```powershell
az login --allow-no-subscriptions --scope api://33333333-3333-3333-3333-333333333333/cli

.\Send-ForSigning.ps1 -Folder D:\ToSign -SignedFolder D:\Signed `
  -Server https://brigalow.example.gov.au `
  -Organisation 11111111-1111-1111-1111-111111111111 `
  -Project 22222222-2222-2222-2222-222222222222 `
  -Application 33333333-3333-3333-3333-333333333333
```

Your session lasts up to an hour. The script signs in again by itself if it needs longer.

**With a token,** leave out `-Application` and paste the token when it asks. It isn't an option on the command line, because Windows can keep a record of commands.

![While it waits for the checks. The address is hidden](../proof/folders/send-progress.png)

It stops once every file has been checked. **Files that need a reviewer don't hold it up.** Run the same command again when they've decided, and it collects them.

| Option | What it does |
| --- | --- |
| `-Folder` | The folder to send. It includes the folders inside |
| `-SignedFolder` | A new folder for the signed copies. Use the same one each time you run it |
| `-Application` | Signs in as you. It's the ID of Brigalow's app in Microsoft Entra |
| `-Tenant` | Your Microsoft Entra tenant, if your Azure CLI knows about more than one |
| `-Ticket` | A change or ticket number to show with every file |
| `-Exclude` | Files to leave out, such as `'vendor/*'` |
| `-RemoveSignatures` | Takes old signatures off your scripts before sending them. [When to use it](#if-your-scripts-are-already-signed) |
| `-BatchSize` | How many files to send as one folder. The usual number is 1,000, which is also the most |

## Read the result

![When it finishes. The address and IDs are hidden](../proof/folders/send-console.png)

Signed copies are in the same places under `-SignedFolder`. `Signing results.csv`, next to them, lists every file:

| Result | What it means | What to do |
| --- | --- | --- |
| **Signed** | The signed copy is saved. **What Windows says here** should be `Valid`. If it's `UnknownError`, this computer doesn't trust your signing certificate | Nothing |
| **Needs review** | A person has to decide | Run it again later |
| **Waiting for a service** | Brigalow can't reach a service it needs, such as the signing key or timestamp service. It keeps trying for 24 hours, and nobody has to approve it again | Run it again later |
| **Blocked** or **Rejected** | It's dangerous, a reviewer said no, or whoever sent it withdrew it. The details say which | Follow the link to see why. Fix the original, then run it again |
| **Couldn't finish** | Something went wrong during the checks | Run it again |
| **Not reviewed in time** | Nobody decided before the time limit | Run it again to ask again |
| **Can't be signed** | It's already signed, too big, or a kind that can't be sent from here, such as a `.bat` file, an Access database or a program. Brigalow didn't look inside those | Read the details, which say what to do about each kind. If it's your own script and already signed, use `-RemoveSignatures` |

`$LASTEXITCODE` is 0 if everything that can be signed is, 2 if some are waiting for a reviewer or for a service that Brigalow can't reach, 3 if some weren't signed, and 1 if it had to stop.

## If your scripts are already signed

Brigalow doesn't accept a script that's already signed, because a second signature would hide the first. If your organisation wrote the scripts and signed them another way, add `-RemoveSignatures`:

- Each script is sent without its old signature, exactly as it was before it was signed. Brigalow then checks it like any other, and a person may have to approve it.
- **Your own files don't change.** Replace them with the signed copies when you're ready.
- **Use it every time you send that folder.** Otherwise the next run says the scripts still have old signatures.
- At the end, it lists whose certificates the old signatures were made with. `Signing results.csv` says it for each script. Its SHA-256 is for the script without the old signature, so `Get-FileHash` gives a different one for your file.
- It only takes off a whole signature at the very end of a script. If there's anything odd about it, such as code after it, the script is left out as before. Look at those yourself.

**Leave out a supplier's scripts,** with `-Exclude 'vendor/*'`. Trust the supplier's certificate instead, so people can still see who wrote them. Reviewers can't tell that a script had another signature, so tell them if it matters. Office files don't need it, because Brigalow replaces their old signatures itself.

## Run it every night

Use Task Scheduler, with a service account that can read the originals and write to the signed folder. Put the token in that account's `BRIGALOW_TOKEN` environment variable. **Anyone who can sign in as that account can use the token,** so don't share the account.

A token lasts up to 30 days. When it ends, the script stops and says so. Put in a new one, and it carries on. A new token can't see what the old one sent, so files that were still waiting for a reviewer are sent again.

## If it stops

If Brigalow doesn't answer, the script keeps trying for five minutes. Use `-Patience` with a number of seconds to change that.

After that, run the same command again. It keeps a short list of what it has sent in `brigalow.json` in the signed folder, and Brigalow knows the rest. Nothing is sent twice.

| Message | What to do |
| --- | --- |
| Brigalow didn't accept the token | It has expired, or been turned off. Ask for a new one |
| The Azure CLI couldn't sign you in | Run the `az login` command it shows. Some organisations ask you to do this every day |
| Brigalow didn't let you in | Check that you can sign in to the website, and that both IDs are right |
| Brigalow doesn't know that organisation or project | Check both IDs. The token may be for another project |
| What came back for a file isn't the script that was sent | It wasn't saved. Something may be standing in for Brigalow. Don't use any copies from this run. Check `-Server`, turn off the token, and tell your security team |
| Couldn't reach the address | Check the address, your VPN and your proxy |
| Two files have names that Windows can't tell apart | They're in the same place, and their names differ only in capital letters. Nothing was sent. Rename one, or leave one out with `-Exclude` |
| The folder isn't empty | Choose a new `-SignedFolder`, or the one you used for this folder last time |

## What it doesn't do

- **Put signed copies over the originals.** Check a few first, then copy them yourself.
- **Send programs and installers.** Each one needs a note about where it came from, so upload those on the **Scripts** page.
- **Go faster than the checks.** Each file gets a new sandbox. On Azure, 120 small scripts took [28 minutes](../proof/folders/README.md#a-bigger-folder).

We test it with every change, in Windows PowerShell 5.1 and PowerShell 7.

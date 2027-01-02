# Send email from Brigalow

Brigalow can email reviewers when a file needs them, remind them, tell people what happened to their uploads, and warn administrators when something needs attention. It sends through Microsoft Graph from a Microsoft 365 mailbox, signed in as its own managed identity. There's no password to store.

An email never approves anything. It links to the file's page, where the reviewer signs in, checks the file and decides.

## What it sends

| Who | When |
| --- | --- |
| Reviewers | A script, Office file, program or installer needs their decision. Again after 24 hours, and 24 hours before it closes |
| Whoever uploaded it | A reviewer approves or rejects it, or nobody decides in time |
| Administrators | Someone is waiting for access. Nobody can approve a file. A signed file turns up on a threat list, or a threat list removes an entry that still blocks signed files. Someone is given the Approver or Administrator role. An administrator is blocked or loses the Administrator role (that person gets the email too). Someone chooses when old files will be deleted. The audit log has failed to reach your SIEM for an hour, or a threat list to update for a day. |
| Administrators, the file's owner, whoever uploaded it and everyone who downloaded it | A signed file is blocked afterwards, because of something found later or because a reviewer stopped it |
| Whoever uploaded or downloaded it | A signed file turns up on a threat list, asking them not to run it until administrators have checked |
| The file's owner | A signed file turns up on a threat list, or needs a reviewer. If owners are asked whether their files are still needed, two weeks before a file is due and when it is. Administrators get those if nobody can answer |
| A new owner | An administrator hands them files. One email, however many there are |
| Administrators, and reviewers who can read it | A signed file that nobody read needs a reviewer. One message a day, however many there are |
| Administrators | Someone ends a hold on a file |
| Administrators | An API token stops working in 5 days, and again a day before. Ones made to last less than a week are left out |
| Administrators | Somebody makes a signing policy or an API token |
| Administrators and that project's project administrators | A new signing policy is waiting for a second administrator to confirm it |
| Administrators and key custodians | A signing key is activated, or a certificate authority revokes its certificate. A signing certificate expires in 60, 30, 14, 7 or 1 days, or has expired. Certificates that renew themselves are left out |
| Administrators and key custodians | An active key that signs files or build records is turned off where it's kept, such as in Azure Key Vault, or deleted there. Keys for tests are left out. Sent once while it stays off, and again if it's turned back on and off later |

Once a signing key is turned off in Brigalow, or its certificate expires, reviewers don't get emails about files that need it, because nobody can sign them. The same goes for a key for build records, but only for files from builds that need a record. If a key is only turned off in the vault, reviewers still get emails as usual while uploaded files wait for up to a day.

**When a key is off in the vault,** the email goes only to administrators and key custodians for the whole organisation, never to people who only have roles in projects or to another organisation. It names the key and its project, says what the key is for and what waits for it, links to the key's page, and says what to do: ask whoever looks after the vault to turn it back on if it was a mistake. If it was on purpose, disable the key in Brigalow too, and replace it with SOP 8. **If no other project has a key, have it turned on again first, and leave it on until SOP 8 has disconnected it** (step 12), because Brigalow can't start again while it's off. This email only comes for keys in Azure Key Vault: an HSM doesn't tell Brigalow that somebody turned a key off. There's no separate setting for it: it's on by default whenever email is set up. Brigalow sends it once it notices the key is off (at startup, when a file needs the key, or when `/healthz` checks it). It doesn't repeat while the key stays off, even across a restart. Brigalow asks the vault about the key again just before it sends the email. If the key is back on, or was disabled in Brigalow, it isn't sent. After an upgrade, any active key already off in the vault sends an email once email is on, also if an old copy of Brigalow was still running and dropped the first one.

**A [folder](../decisions/0009-folders.md) counts as one thing.** Reviewers get one message a day about it while files are waiting for them, and another before the first one closes. Whoever sent it gets one at the end.

Several things for one person go in one email, and nobody gets the same one twice. An email has the file's name, who uploaded it and any reviewer's reason. If a signed file was stopped in another team's project, or the reader no longer has a role that can open it, the email leaves out who stopped it and why, and tells them to ask an administrator. One to an administrator about a threat list also says what matched. Whoever was asked to wait because of a threat list hears when the file can be used again. No email ever has the file itself.

People are written to at their sign-in name, so that has to be their email address. The **Email** page lists anyone Brigalow can't reach.

## Set it up in Azure

You need a mailbox, an Exchange administrator, and Brigalow [installed in Azure](azure-setup.md). These steps are for a mailbox in the same Microsoft Entra tenant as Brigalow. If yours is in another one, such as when email and Azure belong to different organisations, follow the next section instead.

1. Create a shared mailbox, such as `brigalow@example.gov.au`.
2. In a [working session](azure-setup.md#open-a-working-session), get the two IDs Exchange needs:

   ```bash
   echo "AppId:    $(output identityClientId)"
   echo "ObjectId: $(output identityPrincipalId)"
   ```

3. Ask an Exchange administrator to run this in Exchange Online PowerShell. It lets Brigalow send from that mailbox and no other:

   ```powershell
   Connect-ExchangeOnline
   New-ServicePrincipal -AppId <AppId> -ObjectId <ObjectId> -DisplayName "Brigalow"
   New-ManagementScope -Name "Brigalow mailbox" -RecipientRestrictionFilter "Alias -eq 'brigalow'"
   New-ManagementRoleAssignment -App <ObjectId> -Role "Application Mail.Send" -CustomResourceScope "Brigalow mailbox"
   Test-ServicePrincipalAuthorization -Identity <ObjectId> -Resource brigalow@example.gov.au
   ```

   The last command should show `Application Mail.Send` with **InScope** as `True`. Run it again with someone else's mailbox. It should say `False`.

   **Don't also give Brigalow the `Mail.Send` permission in Entra ID.** The two add together, and that one covers every mailbox in your organisation.

4. Add these to `$W/app-command`, then run it:

   ```bash
   --email-from brigalow@example.gov.au --time-zone Australia/Sydney
   ```

5. In Brigalow, open **Email** and choose **Send me a test email**.

Exchange can take between 30 minutes and 2 hours to notice a new permission. Until then, the page says Brigalow isn't allowed to send from the mailbox. It keeps trying.

## When the mailbox is in another tenant

A managed identity only works in its own tenant. So you register a small app that trusts it, and the other tenant approves that app. There's still no password: the app has none, and only Brigalow's identity can use it.

**In Brigalow's tenant**

1. In a [working session](azure-setup.md#open-a-working-session), register the app. It needs no permissions of its own:

   ```bash
   MAIL_APP=$(az ad app create --display-name "Brigalow email" --sign-in-audience AzureADMultipleOrgs --query appId -o tsv)
   az ad app federated-credential create --id "$MAIL_APP" --parameters "{
     \"name\": \"brigalow\",
     \"issuer\": \"https://login.microsoftonline.com/$(az account show --subscription "$S" --query tenantId -o tsv)/v2.0\",
     \"subject\": \"$(output identityPrincipalId)\",
     \"audiences\": [\"api://AzureADTokenExchange\"]}"
   echo "$MAIL_APP"
   ```

**In the mailbox's tenant**

2. Create a shared mailbox, such as `brigalow@example.gov.au`.
3. An administrator signs in to that tenant with the Azure CLI and approves the app. This prints the ID Exchange needs:

   ```bash
   az login --tenant <the mailbox's tenant ID> --allow-no-subscriptions
   az ad sp create --id <app ID from step 1> --query id -o tsv
   ```

4. An Exchange administrator runs the PowerShell commands from the section above. For `<AppId>`, use the app ID from step 1. For `<ObjectId>`, use the ID from step 3 here. **Don't use the managed identity's IDs,** because that tenant doesn't know them.

**Back in the working session**

5. Add these to `$W/app-command`, then run it:

   ```bash
   --email-from brigalow@example.gov.au --time-zone Australia/Sydney \
   --email-tenant <the mailbox's tenant ID> --email-app <app ID from step 1>
   ```

6. In Brigalow, open **Email** and choose **Send me a test email**.

To stop Brigalow sending, the mailbox's tenant can delete the app from its **Enterprise applications** at any time.

## Settings

If you don't use our Azure tool, add this to Brigalow's configuration. It only works where Azure provides a managed identity, such as Container Apps or App Service.

```toml
[[email]]
org = "<organisation UUID>"
from = "brigalow@example.gov.au"
client_id = "<client ID of Brigalow's managed identity>"
tenant_id = "<tenant ID>"           # only if the mailbox is in another tenant
app_id = "<app ID>"                 # and the app that tenant approved
time_zone = "Australia/Sydney"      # for the times in emails; UTC if you leave it out
remind_after_hours = [24]           # up to 168, and up to 10 times altogether
remind_before_hours = [24]
```

## If it isn't working

The **Email** page says what's wrong.

| It says | What to do |
| --- | --- |
| Brigalow isn't allowed to send from this mailbox | Wait two hours after step 3, then run the test command again. Check that the scope's filter matches the mailbox's alias |
| Microsoft 365 has no mailbox at that address | Check the address, and that it's a mailbox and not only a group |
| The organisation that owns the mailbox hasn't approved Brigalow's email app | An administrator in the mailbox's tenant needs to do step 3 of *When the mailbox is in another tenant* |
| The organisation that owns the mailbox didn't let Brigalow sign in | Compare the app's federated credential with Brigalow's identity: the issuer, subject and audience must match exactly. Then check that tenant's sign-in logs, under **Service principal sign-ins** |
| Azure didn't give Brigalow a sign-in token | The managed identity was removed from the app. Run the app command again |
| Brigalow couldn't reach Microsoft Graph, or Microsoft's sign-in service | Something is blocking `graph.microsoft.com` or `login.microsoftonline.com` |

Brigalow keeps trying. When email is back, it sends what still matters and leaves out anything that's been dealt with. It gives up on a message after about a week. If email was down for more than a day, some may be too late to act on, so look at **Approvals**, **Keys**, **Users**, **Threat lists** and **Retention** yourself. Check the **Audit log** for holds that were ended, too.

We tested this against a stand-in for Microsoft Graph, including an outage. On Azure, Brigalow then sent a real review email from a shared mailbox in another tenant, and the reviewer received it. We haven't tried a mailbox in Brigalow's own tenant, which skips one step, so send the test email before you rely on it.

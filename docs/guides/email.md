# Send email from Brigalow

Brigalow can email reviewers when a script needs them, remind them, tell authors the result, and warn administrators when something needs attention. It sends through Microsoft Graph from a Microsoft 365 mailbox, signed in as its own managed identity. There's no password to store.

An email never approves anything. It links to the script's page, where the reviewer signs in, reads the script and decides.

## What it sends

| Who | When |
| --- | --- |
| Reviewers | A script needs their decision. Again after 24 hours, and 24 hours before it closes |
| Script authors | A reviewer approves or rejects their script, or nobody decides in time |
| Administrators | Someone is waiting for access. Nobody can approve a script. A signed script turns up on a threat list. The audit log has failed to reach your SIEM for an hour, or a threat list to update for a day. The signing certificate expires in 60, 30, 14, 7 or 1 days |

Several things for one person go in one email, and nobody gets the same one twice. An email has the script's name, who uploaded it and any reviewer's reason. It never has the script itself.

People are written to at their sign-in name, so that has to be their email address. The **Email** page lists anyone Brigalow can't reach.

## Set it up in Azure

You need a mailbox, an Exchange administrator, and Brigalow [installed in Azure](azure-setup.md).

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

## Settings

If you don't use our Azure tool, add this to Brigalow's configuration. It only works where Azure provides a managed identity, such as Container Apps or App Service.

```toml
[[email]]
org = "<organisation UUID>"
from = "brigalow@example.gov.au"
client_id = "<client ID of Brigalow's managed identity>"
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
| Azure didn't give Brigalow a sign-in token | The managed identity was removed from the app. Run the app command again |
| Brigalow couldn't reach Microsoft Graph | Something is blocking `graph.microsoft.com` |

Nothing is lost while it's down. When it's back, Brigalow sends what still matters and leaves out anything that's been dealt with.

We tested this against a stand-in for Microsoft Graph, including an outage. On Azure, Brigalow's managed identity signed in to the real Graph, which correctly said that our test mailbox didn't exist. We haven't sent an email from a real mailbox yet, so use the test email before you rely on it.

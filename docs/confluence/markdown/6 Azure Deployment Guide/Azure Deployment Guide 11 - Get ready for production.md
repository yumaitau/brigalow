# Azure Deployment Guide 11 - Get ready for production

![A production design to aim for](images/azure-production.png)

*Figure 1. A production design to aim for*

> **Warning:** **Nobody outside the project has tested Brigalow’s security yet.** Arrange an independent test of your own set-up before you rely on it.

> **Warning:** We’ve installed and tested the design in section 1. We haven’t installed the one in this picture. The templates now have an option for each part that’s different, in section 11.2. **Those options are written, and the templates compile, but nobody has deployed them in Azure yet.** Try each one on your test site first.

## 11.1 Changes you can make now

Run these after the install. They work with the templates as they are.

**Keep database backups for longer:**

``` bash
PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --backup-retention 35
```

**Remove the daily limit on logs, and keep them for a year.** With the limit on, Azure stops collecting for the rest of the day once it’s reached:

``` bash
az monitor log-analytics workspace update --subscription "$S" -g "$G" -n brigalow-logs --quota -1 --retention-time 365
```

**Allow only Australian regions,** with the built-in *Allowed locations* Azure Policy on the subscription.

> **Note:** Running `deploy --stage azure` again puts the template’s own settings back, including the backup and log settings above. The options in section 11.2 are different: they stay as you chose them. You don’t need to run it for an ordinary upgrade.

## 11.2 Options that add to the templates

> **Warning:** **These options haven’t been deployed in Azure yet.** They’re written, the templates compile, and our tests check what the tool would send. The steps come from Microsoft’s documentation. Use them on a test site first, one at a time, and run the checks in section 10.1 after each.

All of them are off until you choose them. Without them, you get exactly what section 1 describes.

| Option | Stage | What it does | On a site you already have |
|----|----|----|----|
| `--private-registry` | `azure` | The website’s image comes from a second registry that’s closed to the internet | Yes |
| `--private-monitor` | `azure` | The audit log reaches Azure Monitor through a private address | Yes |
| `--firewall <address>` | `azure` | Everything the website sends out goes through your firewall | Yes, once the networks are connected |
| `--zone-redundant-database` | `azure` | Keeps a second copy of the database in another data centre | Yes, after moving to a bigger size. Australia East only |
| `--database-storage <GB>` | `azure` | More room for uploads: 64, 128, 256, 512, 1024, 2048 or 4096 | Yes. **It can’t be made smaller again** |
| `--sentinel-workspace <ID>` | `app` | The audit log goes to your security team’s workspace | Yes |

You need **Owner** on the subscription, as you did to install. Add the `azure` ones to that command, such as:

``` bash
deploy --stage azure --private-registry --database-storage 128
```

**Each `azure` option stays on until you turn it off.** The tool keeps your choices in `state.json`, in your private folder, and lists them each time. Store the folder again afterwards. If the folder doesn’t know about something that Azure has, the tool stops and changes nothing. To turn one off, name it once: `deploy --stage azure --turn-off firewall`.

Each run of this stage also gives the database’s owner a new password. **If the stage stops partway, Key Vault may have a newer password than the database.** The website goes on working, because it doesn’t use that one. Upgrades and other set-up jobs do, and can’t sign in. The tool says so when it happens. Fix what it names, then run the same command again until it says `created`.

**What nobody knows yet,** because these options haven’t been deployed:

- whether a site on the internet still answers visitors once its outbound traffic goes to a firewall. Nothing we found in Microsoft’s documentation says it can’t
- whether `--private-monitor` works together with `--sentinel-workspace`, when your security team’s workspace isn’t in Brigalow’s private link scope
- how long the new DNS names take to work after `--private-monitor`. Until they do, audit entries wait in Brigalow
- whether Azure keeps your network connections when the template runs again. The tool checks each time
- whether **Log Analytics Contributor** on your security team’s workspace is enough for Azure to accept the rule that sends entries there

**Steps in order, if you want them all:**

1.  Run the `azure` stage with `--private-registry`, `--private-monitor` and `--database-storage`. For a new site, add `--zone-redundant-database` too.
2.  For a new site, carry on with sections 5.4 to 10, and check that it works. For one you already have, run `source "$W/app-command"`.
3.  On a site you already have, move the database to a bigger size, then add `--zone-redundant-database`.
4.  Have your network team connect the networks and add the firewall’s rules. Only then add `--firewall`.
5.  Add `--sentinel-workspace` to `$W/app-command` and run it.

## 11.3 Keep the website’s image in a private registry

With `--private-registry`, the template makes a second registry. It’s the Premium size, has a private endpoint and a DNS zone, and doesn’t accept connections from the internet. The website and the database jobs fetch their images from it.

**The first registry stays, and stays on the internet.** It still refuses anyone without a role or a password. Two things need it:

- **Building images.** `az acr build` runs on Microsoft’s computers, outside your network. Microsoft can run builds inside a network, but not in Australia.
- **Sandboxes.** Azure Container Instances can only fetch from a closed registry with a managed identity. Brigalow’s sandboxes have none on purpose, because they run files that nobody trusts yet.

If your rules don’t allow any registry on the internet, this option doesn’t meet them. That needs a change to Brigalow itself, and a decision about giving sandboxes an identity.

1.  Run `deploy --stage azure --private-registry`.
2.  For a new site, build the images as in section 5.4. Nothing in those commands changes.
3.  Run `source "$W/app-command"`, or the next step in section 6 for a new site.

You don’t copy anything yourself. Before it starts the website or a database job, the tool has Azure copy that exact image across. Upgrades work the same way as before.

**Check it worked.** This should show an address that ends in `private.azurecr.io`:

``` bash
az containerapp show --subscription "$S" -g "$G" -n brigalow --query "properties.template.containers[0].image" -o tsv
```

If the copy is refused, check in the portal that the private registry still has **Allow trusted Microsoft services** turned on.

## 11.4 Reach Azure Monitor privately

`--private-monitor` makes an Azure Monitor Private Link Scope with a private endpoint and three DNS zones, and adds Brigalow’s workspace to it. The `app` stage then adds the data collection endpoint, and closes that to the internet.

1.  Run `deploy --stage azure --private-monitor`.
2.  Run `source "$W/app-command"`, with `--sentinel` in it.
3.  On Brigalow’s **Sentinel** page, choose **Send a test entry**. The new DNS names take a while to work, and we don’t know how long. Entries wait in Brigalow until they get through.

| What | Afterwards |
|----|----|
| Sending the audit log | Only from Brigalow’s network |
| Sending other logs straight to this workspace | Refused from the internet |
| The website’s own log and the vault’s log | No change. Azure passes them on itself |
| Searching the logs in the portal | No change. It still works from anywhere, for people with a role |

**What it does to the rest of your network.** These DNS zones cover Azure Monitor as a whole, not only Brigalow. The template links them to `brigalow-net` and nothing else, so other networks don’t notice. If someone links them to another network, or forwards your DNS through them, everything there uses Brigalow’s private endpoint to reach Azure Monitor.

**If your organisation already has a private link scope, talk to its owners first.** Microsoft allows one for each network, and recommends one for all networks that share DNS. Use theirs instead of this option, and ask them to add the workspace `brigalow-logs` and the endpoint `brigalow-dce` to it. Running the `app` stage opens the endpoint to the internet again in that case, because the tool doesn’t know about their scope.

## 11.5 Send outbound traffic through your firewall

`--firewall` adds a route table to the website’s subnet, so everything that leaves for the internet goes to your firewall’s private address. The sandbox has no way out, so it doesn’t need one. The database’s subnet is left alone, because Microsoft doesn’t support sending its storage traffic through a firewall.

The template doesn’t make the firewall, or connect the networks. Your network team does both.

1.  Make the site without `--firewall`, and check that it works.
2.  Have your network team connect `brigalow-net` to the firewall’s network with peering, in both directions. On Brigalow’s side, **Allow forwarded traffic** has to be on.
3.  Have them allow the addresses below, from Brigalow’s network range.
4.  Run `deploy --stage azure --firewall 10.0.1.4`, with your firewall’s private address. The tool stops if no connected network has that address, because the site would lose its way out.
5.  Do the checks in section 10.1 again, and send a test entry and a test email if you use them. Then look for anything the firewall refused.

| Allow, on port 443 | Why | When |
|----|----|----|
| `login.microsoftonline.com`, `*.login.microsoftonline.com`, `login.microsoft.com`, `*.login.microsoft.com`, `*.identity.azure.net` | Sign-in, and Brigalow’s own identity | Always |
| `management.azure.com` | Starting sandboxes | Always |
| `mcr.microsoft.com`, `*.data.mcr.microsoft.com`, `packages.aks.azure.com`, `acs-mirror.azureedge.net` | Azure Container Apps needs these itself | Always |
| Your registry’s address, from `output registryServer`, and `*.blob.core.windows.net` | The website’s image | Unless you use `--private-registry` |
| `*.ingest.monitor.azure.com` | The audit log | With `--sentinel`, unless you use `--private-monitor` |
| `graph.microsoft.com` | Email | With `--email-from` |
| Each of your timestamp services | Timestamps | With `--tsa` |
| Your certificate authority’s web server. **Often port 80** | Its list of revoked certificates | With `--revocation-list` |
| The address in your Artifact Signing file | Signing | With `--artifact-signing` |
| Your threat lists, your webhook, and your build system’s public keys | Each of those | If you use them |

*Every connection*, in `docs/assurance/connections.md`, says what stops if you block each one. Key Vault and the database aren’t in the table, because Brigalow reaches them inside its own network.

**Don’t have the firewall open the encrypted traffic** to sign-in, Azure’s management address, Azure Monitor or Artifact Signing. Brigalow can’t be told to trust your firewall’s certificate for those.

**If people reach the site from your own network,** traffic has to take the same path in both directions. Answers to networks that are peered directly go straight back. Answers to anywhere further away, such as an office behind a VPN, now go to the firewall. Have your network team send the requests through it too, or the firewall drops the answers.

**If the site stops,** run `deploy --stage azure --turn-off firewall`. That takes the route away. If that run stops partway, run `deploy --stage azure` again and it finishes the job.

**If your network team has put a route table of their own on the website’s subnet,** the tool leaves it there and says so. A subnet can only have one, so `--firewall` stops instead of replacing theirs. If theirs already sends traffic to the firewall, you don’t need the option.

**Each time you run the `azure` stage,** the tool checks that the connections to your other networks are still there, even if the stage failed. If one has gone, it names it, and goes on naming it each time until it’s back. If your network team took it away on purpose, add `--connection-gone <name>` once.

## 11.6 Keep a second copy of the database

With `--zone-redundant-database`, Azure keeps a standby copy of the database in another data centre in Australia East, and switches to it if the first one fails. Microsoft says that usually takes one to two minutes. Australia Southeast doesn’t have separate zones, so the tool refuses it there.

**This protects the database and nothing else.** Brigalow still runs as one copy, and the site is down while the database switches. Keep your backups too, because a mistake reaches both copies straight away.

The small size in the template can’t have a second copy, so this uses General Purpose, `Standard_D2ds_v5`. If you’ve chosen a bigger one, the tool keeps it. You pay for two servers.

- **For a new site,** add the option to the `azure` stage.

- **For a site you already have,** move the database first. The site stops for a few minutes:

  ``` bash
  PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
  az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --tier GeneralPurpose --sku-name Standard_D2ds_v5
  deploy --stage azure --zone-redundant-database
  ```

- **For a site that has moved to a restored database (SOP 15),** the template doesn’t know the one in use, and a restore never brings the second copy. Run the first two lines above, then this instead of the third:

  ``` bash
  az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --zonal-resiliency Enabled
  ```

**`--zonal-resiliency` needs version 2.87.0 or later of the Azure CLI.** `az version` shows yours. Older ones call it `--high-availability`, with `ZoneRedundant` or `Disabled` after it. The tool looks at your version before it shows you a command.

To turn it off, remove the second copy first, then run the stage. That also puts the small size back, and the site stops for a few minutes again. On a site that has moved to a restored database, the last line only makes the tool forget the choice, and that database stays the size it is:

``` bash
PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --zonal-resiliency Disabled
deploy --stage azure --turn-off zone-redundant-database
```

## 11.7 Give the database more room

A program can be 50 MB, and the template gives the database 32 GB. Brigalow keeps every upload unless you choose a period on its **Retention** page. `deploy --stage azure --database-storage 128` gives it more.

**Microsoft says the database keeps running while its storage grows, except when it goes from a smaller size to 4096.** That restarts it, and the site is down until it’s back. Do that one when nobody needs the site.

**Azure can’t make it smaller again,** so go up one size at a time. The tool refuses a smaller number. If someone has already added storage in the portal, the tool keeps it.

**If you’ve moved to a restored database (SOP 15),** the template doesn’t know that one. The tool stops, and shows the commands that change it directly. What you chose for the first database doesn’t apply to the restored one. Each time you run the `azure` stage, the tool says what the restored one still lacks.

## 11.8 Use your security team’s workspace

`--sentinel-workspace` puts the `Brigalow_CL` table in a Log Analytics workspace that your security team already watches. It can be in another resource group or subscription. It has to be in the same region as Brigalow, and the same Entra ID tenant.

1.  Ask the workspace’s owner for its ID, and for the **Log Analytics Contributor** role on the workspace itself. You don’t need a role on its resource group. The command that shows the ID is `az monitor log-analytics workspace show -g <group> -n <name> --query id -o tsv`.
2.  Add `--sentinel-workspace "<ID>"` to `$W/app-command`, beside `--sentinel`, and run it.
3.  On Brigalow’s **Sentinel** page, choose **Send a test entry**. Have your security team look for it in their workspace.

**Whoever runs the `app` stage should have that role each time.** The first run makes the table. Later ones look at it, and leave it alone if it’s complete, so how long your security team keeps the entries is up to them. Brigalow itself gets no role on the workspace. It can only use its own data collection rule.

Entries that were already sent stay in the old workspace. Vault and website logs still go to Brigalow’s own. If you leave the option out later, the `app` stage stops, as it does for its other options.

## 11.9 Delete what an option leaves behind

Turning off `--private-registry` or `--private-monitor` doesn’t delete anything, and Azure goes on charging for it. **Run the `app` stage first,** so that nothing uses them any more.

For the private registry:

``` bash
az network private-endpoint delete --subscription "$S" -g "$G" -n brigalow-acr-link
az acr delete --subscription "$S" -n "$(output registryName)private" --yes
az network private-dns link vnet delete --subscription "$S" -g "$G" -z privatelink.azurecr.io -n net --yes
az network private-dns zone delete --subscription "$S" -g "$G" -n privatelink.azurecr.io --yes
```

For Azure Monitor, take the DNS links away first. Otherwise Brigalow goes on looking for the private address:

``` bash
zones="privatelink.monitor.azure.com privatelink.oms.opinsights.azure.com privatelink.ods.opinsights.azure.com"
for z in $(echo $zones); do az network private-dns link vnet delete --subscription "$S" -g "$G" -z "$z" -n net --yes; done
az network private-endpoint delete --subscription "$S" -g "$G" -n brigalow-monitor-link
for z in $(echo $zones); do az network private-dns zone delete --subscription "$S" -g "$G" -n "$z" --yes; done
for r in workspace collector; do
  az monitor private-link-scope scoped-resource delete --subscription "$S" -g "$G" --scope-name brigalow-monitor -n "$r" --yes
done
az resource delete --subscription "$S" -g "$G" --resource-type Microsoft.Insights/privateLinkScopes -n brigalow-monitor
```

## 11.10 What to know about availability

Brigalow runs as **one copy**. It doesn’t support two.

| If this happens | People will notice | Signed files already on computers |
|----|----|----|
| You upgrade or change a setting | Anyone partway through signing in has to start again | Keep working |
| The container stops | The site is down until Azure restarts it | Keep working |
| The database stops | The site is down | Keep working |
| The vault can’t be reached | No new signatures. If Brigalow restarts in that time, it doesn’t start until the vault is back. Azure keeps trying, and can take a few minutes to notice | Keep working |
| One project’s key is turned off in the vault, and another’s works | That project’s files wait for up to a day. The others go on as usual, also after a restart | Keep working |
| Entra ID is down | Nobody new can sign in | Keep working |

Computers never contact Brigalow to check a signature, so an outage stops new signatures and nothing else.

## 11.11 Sign-off before real use

| Item | Done by | Date |
|----|----|----|
| Independent security review of this set-up |  |  |
| Real certificate loaded, and the test one not trusted anywhere in production |  |  |
| At least two administrators and two approvers |  |  |
| Conditional Access on, and tested |  |  |
| Nobody has a role that opens the vault, and alerts are set for changes to its roles and network |  |  |
| Backups set, and a restore practised (SOP 15) |  |  |
| Audit log reaching the SIEM (section 10.3), with alerts (*Administrator Guide*, guide 6) |  |  |
| Emergency key procedure read by everyone who’d do it (SOP 9) |  |  |
| If you’ll sign programs, App Control on and tested on your own computers |  |  |
| Private folder kept where only Azure operators can change it, and other copies deleted |  |  |
| How long to keep uploads agreed with the records team |  |  |

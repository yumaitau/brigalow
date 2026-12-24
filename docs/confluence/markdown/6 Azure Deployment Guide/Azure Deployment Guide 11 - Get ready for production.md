# Azure Deployment Guide 11 - Get ready for production

![A production design to aim for](images/azure-production.png)

*Figure 1. A production design to aim for*

> **Warning:** **Nobody outside the project has tested Brigalow’s security yet.** Arrange an independent test of your own set-up before you rely on it.

> **Warning:** We’ve installed and tested the design in section 1. We haven’t built the one in this picture. It shows what we’d aim for, and the table says which parts you’d need to add. Try it on your test site first.

## 11.1 Changes you can make now

Run these after the install. They work with the templates as they are.

**Keep database backups for longer:**

``` bash
PG=$(az postgres flexible-server list --subscription "$S" -g "$G" --query "[0].name" -o tsv)
az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --backup-retention 35
```

**Remove the daily limit on logs, and keep them for a year.** With the limit on, Azure stops collecting for the rest of the day once it’s reached:

``` bash
az monitor log-analytics workspace update --subscription "$S" -g "$G" -n brigalow-logs --quota -1 --retention-time 365
```

**Allow only Australian regions,** with the built-in *Allowed locations* Azure Policy on the subscription.

> **Note:** Running `deploy --stage azure` again puts the template’s own settings back, including the backup and log settings above. You don’t need to run it for an ordinary upgrade.

## 11.2 Changes that need work on the templates

| Change | Why | What’s involved |
|----|----|----|
| Internal address only | The site can’t be reached from the internet at all | Set `internal: true` in `main.bicep` before the first install. It can’t be changed later. You’ll also need private DNS |
| Private endpoint for the registry | It stops accepting connections from outside | Move it to the Premium size, add the endpoint and DNS zones, then turn off public access |
| Private link for Azure Monitor | The data collection endpoint stops accepting connections from outside. It already refuses anyone but Brigalow | Add the endpoint and workspace to an Azure Monitor Private Link Scope. This affects how everything on the network reaches Azure Monitor |
| Hub network and firewall | Everything goes through your usual controls | Peer the networks, and route outbound traffic through the firewall |
| Zone-redundant database | It survives the loss of one data centre | A General Purpose database, in a region with availability zones |
| Your security team’s workspace | They already watch it | Deploy `sentinel.bicep` to that workspace |
| More database storage | A program can be 50 MB, and the template gives the database 32 GB. Brigalow keeps every upload unless you choose a period on its **Retention** page | Raise `storageSizeGB` in `main.bicep`. Azure can’t make it smaller again |

## 11.3 What to know about availability

Brigalow runs as **one copy**. It doesn’t support two.

| If this happens | People will notice | Signed files already on computers |
|----|----|----|
| You upgrade or change a setting | Anyone partway through signing in has to start again | Keep working |
| The container stops | The site is down until Azure restarts it | Keep working |
| The database stops | The site is down | Keep working |
| The vault can’t be reached | No new signatures, and the site may show as unavailable | Keep working |
| Entra ID is down | Nobody new can sign in | Keep working |

Computers never contact Brigalow to check a signature, so an outage stops new signatures and nothing else.

## 11.4 Sign-off before real use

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

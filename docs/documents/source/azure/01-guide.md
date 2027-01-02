# What you're installing

Brigalow checks PowerShell scripts and signs the ones that pass. If you turn them on, it also takes Office files with macros, and Windows programs and installers. A person has to approve every one of those. On Azure it runs in your own subscription, in an Australian region, and uses Microsoft Entra ID for sign-in.

![What the templates create in Azure](diagrams/azure.png)

| Azure service | What it does here | Size in our template |
|---|---|---|
| **Container Apps** | Runs Brigalow's website and API | One copy, 0.5 CPU, 1 GB of memory |
| **Container Instances** | Scans each upload, and runs scripts, in a throwaway sandbox | 2 CPU, 4 GB, for a few minutes per upload. The Windows sandbox, if you turn it on, takes about six minutes a script |
| **Key Vault Premium** | Holds the signing keys in an HSM, and every password | RSA 3072-bit keys that can't be exported |
| **Private endpoint** | The only way in to Key Vault | One |
| **Azure Database for PostgreSQL** | Keeps uploaded files, decisions and the audit log | Version 16, Burstable B1ms, 32 GB |
| **Container Registry** | Holds the Brigalow and sandbox images | Basic |
| **Log Analytics** | App logs, every use of the vault, and the audit table for Microsoft Sentinel | 30 days, up to 1 GB a day |
| **Data collection endpoint and rule** | The way in to the audit table, if you use Sentinel | One of each |
| **Virtual Network** | Keeps the database, vault and sandboxes private | Four subnets |
| **Managed identity** | How Brigalow signs in to Azure, with no password | Two: one for the website, one for database set-up jobs |

## What you'll have at the end

- A website your staff sign in to with their work account
- A signing key that has never existed outside the HSM
- Harmless scripts signed automatically, and risky ones sent to a reviewer
- An audit log, with a copy in Log Analytics if you want one
- Emails to reviewers and administrators, checks against threat lists, Office macros, and programs and installers, if you want them

## How long it takes

Allow about an hour, plus however long your certificate authority takes to issue one certificate. Creating the Azure resources takes 5 to 15 minutes of that.

# Plan it first

## Keep testing and production apart

![Keep testing and production apart](diagrams/azure-environments.png)

Install a test site first, and keep it. You'll use it to try upgrades and rehearse procedures.

::: danger
Never let production computers trust the test certificate. Anyone who can get a file signed on the test site could then run it in production.
:::

## Decisions to make before you start

| Decision | Our advice | Who decides |
|---|---|---|
| Region | Australia East, or Australia Southeast. The templates refuse any other | Platform team |
| Who can reach the site | List your office and VPN ranges. Nobody else can connect | Network team |
| Whether it's on the internet at all | On, but closed to everyone except the ranges you list. If your rules need it off the internet, choose that now, because it can't be changed later (section 5.3) | Network and security teams |
| Network range | Brigalow's own network uses `10.60.0.0/16`. If you'll connect it to a network that already uses that, choose another now with `--network` (section 5.3) | Network team |
| Certificate authority | Your organisation's own, often Microsoft's Active Directory Certificate Services. The *Administrator Guide*, guide 4, helps you choose and says what to ask for. Brigalow can't use every kind, so do the checks in section 9 before you install. A throwaway one is fine for a test site | Security team |
| Name on the certificate | What people will recognise, such as *Example Department Script Signing*. Windows also shows it when someone installs a signed program, so choose one that suits both | Security team |
| Timestamps | On. They keep signatures valid after the certificate expires. The service sees fingerprints only, but may be overseas | Security team |
| How many approvals | 1 to start | System owner |
| How long to keep uploads | Ask your records team. Brigalow keeps everything until you choose a period on its **Retention** page | Records team |
| Which SIEM | Microsoft Sentinel is the simplest on Azure | Security team |
| Email | A shared mailbox for Brigalow to send from | Exchange administrator |
| Threat lists | Any TAXII 2.1 feed you can join | Security team |
| Office macros | Off to start with. Turn them on at your test site and do the test in SOP 19 before you turn them on in production | Security team |
| Programs and installers | Off to start with. First decide who'll review them, and how they'll check where a file came from. Plan for App Control too, because Windows doesn't check a program's signature without it. SOP 20 has the steps | Security team |

## Which signing service

| | Key Vault HSM key (default) | Azure Artifact Signing (optional) |
|---|---|---|
| Where it signs | Australia | Overseas. Japan East is the closest region |
| What signing sends outside Australia | Nothing, unless you add timestamps | Fingerprints, never files |
| Certificate | From your own authority. You renew it | From Microsoft, replaced about once a day |
| Works with `AllSigned` | Yes | Not practically |
| Works with App Control | Yes | Yes |

Choose the Key Vault key unless you have a particular reason not to.

## What drives the cost

Use the [Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/) for current prices.

| Service | Charged for |
|---|---|
| Key Vault Premium | Each HSM key per month, plus a little per signature |
| PostgreSQL | The server, all the time, and its storage and backups |
| Container Apps | CPU and memory, all the time, because one copy always runs |
| Container Instances | Seconds used by each scan. Checking signed files again uses one container a day, and one for every 100 files after you rebuild the sandbox image |
| Container Registry | A daily rate for the size you choose |
| Log Analytics and Sentinel | Each GB collected, and keeping it past the included period |
| Private endpoint | Each hour it exists, plus a little for the data through it |

# How it's secured on Azure

## The network

![The network, and what may talk to what](diagrams/azure-network.png)

| From | To | Port | Allowed? |
|---|---|---|---|
| Your listed networks | Brigalow | 443 | Yes |
| Anywhere else | Brigalow | any | **No** |
| Brigalow | Sandbox subnet | 8088 | Yes |
| Anything else | Sandbox subnet | any | **No** |
| Sandbox | Anywhere, including the internet and Azure's own DNS and metadata services | any | **No** |
| Brigalow | Database | 5432, encrypted | Yes |
| Internet | Database | any | **No.** It has no public address |
| Brigalow | Key Vault, through its private endpoint | 443 | Yes |
| Internet | Key Vault | any | **No** |
| Brigalow | Entra ID, Azure, data collection endpoint | 443 | Yes |
| Brigalow | Microsoft Graph, your threat feeds, build systems and webhook, if you use them | 443 | Yes |
| Brigalow | Each timestamp service, if you use any. HTTPS only | 443 | Yes |
| Brigalow | Anywhere else | any | Yes. The template doesn't limit it. A firewall can (section 11) |

## Azure permissions

![Who can do what in Azure](diagrams/azure-identity.png)

| Who | Role | On what |
|---|---|---|
| Brigalow | A custom role that can only read keys and sign | This vault only |
| Brigalow | Key Vault Secrets User | Each of its own passwords, one by one |
| Brigalow | AcrPull | This registry only |
| Brigalow | Azure Container Instances Contributor | The sandbox resource group only |
| Brigalow | A custom role that can only join containers to a subnet | The sandbox subnet only |
| Brigalow | Monitoring Metrics Publisher, if you add Sentinel | The data collection rule only |
| Brigalow | Application Mail.Send, if you add email. It's given in Exchange, not Azure | One mailbox only |
| Database set-up jobs | Key Vault Secrets User | The two database passwords only |
| Database set-up jobs | AcrPull | This registry only |
| People | None | Nobody is given a role that opens the vault |

Brigalow can use the signing key, but it can't change, copy or delete keys. Azure's ready-made **Key Vault Crypto User** role allows more than that, so the template makes a smaller one.

The template puts keys and passwords in through Azure Resource Manager, which can add them but can't read passwords back. That's why nobody needs access to what's inside.

## Where the passwords are

Every password is in Key Vault. The deployment tool makes them, so you never see, type or store one. There are two exceptions, and the tool asks you to type them: a threat feed's password, which its owner gives you, and a webhook's key, which the other system needs too.

| Password | Who can read it |
|---|---|
| Website's database login | Brigalow, and database set-up jobs |
| Database owner | Database set-up jobs only. The website can't |
| Fetching the sandbox image | Brigalow |
| Each threat feed | Brigalow |
| The webhook's key | Brigalow |

Everything else signs in as a managed identity and has no password: the vault, the audit log, email and the image registry. To replace the passwords, follow SOP 18.

# Before you start

You need:

- **Owner** on an Azure subscription. The templates assign roles, which Contributor can't do
- permission in Microsoft Entra ID to create an app registration and groups
- a certificate authority that can issue a code-signing certificate, or you can use a throwaway one for a test site. **Get its root certificate now,** because section 6.1 needs it. If you don't know who that is, start with the *Administrator Guide*, guide 4
- a computer with the Azure CLI, Python 3.10 or later, OpenSSL, Git and `curl`
- a copy of the repository. [Install the Entire command](https://docs.entire.com/installation), sign in with `entire login`, then run `entire repo clone et/jusso-dev/brigalow`

![Deployment, start to finish](diagrams/deploy-stages.png)

**Copy the commands from `docs/guides/azure-setup.md` in the repository, not from this document.** Long commands here can be split across lines. The file covers sections 5, 6, 8, 9, 12 and 13. Sections 10.4 to 10.6 are in `email.md` and `threat-lists.md` beside it. The commands in section 11 are only here.

Replace anything in angle brackets, such as `<subscription ID>`, along with the example names, *Example Department*, and the example network, `203.0.113.10/32`.

Run every command from the top folder of the repository, in one terminal window. They're written for macOS or Linux. On Windows, use Windows Subsystem for Linux. Azure Cloud Shell can't finish the job, because its address keeps changing and Brigalow only answers the networks you list. The Python that comes with macOS is too old, so install a newer one.

::: note
If your organisation separates these duties, sections 5, 6.1 and 8 need the platform team, sections 6.2 and 7 need the identity team, and section 9 needs a key custodian and your certificate authority.
:::

# Make the Azure resources

## Choose names and make a private folder

{{setup: 1. Choose names and make a private folder}}

| Name | What it is | Example |
|---|---|---|
| `S` | Subscription ID | From `az account show` |
| `G` | Resource group. A second one ending in `-sandbox` is made later | `rg-brigalow` |
| `W` | Private folder on your computer | Made for you |

## Create the resources

{{setup: 2. Create the Azure resources}}

**Check it worked.** This should list a vault, a registry, a database, a virtual network, an identity, a Log Analytics workspace, a Container Apps environment and a few supporting items:

```bash
az resource list --subscription "$S" -g "$G" --query "[].{name:name, type:type}" -o table
```

## If the site mustn't be on the internet

Do this **instead of** the `deploy --stage azure` command above. Azure fixes both choices when it makes the network, so they can't be changed later:

```bash
deploy --stage azure --internal --network 10.61.0.0/16
```

`--internal` gives the site an address on its own private network and no other. `--network` is only needed if something you'll connect it to already uses `10.60.0.0/16`. It has to be a private range ending in `/16`.

Then your network team needs to do two things:

1. **Connect that network to yours,** with network peering, a VPN or ExpressRoute. It's called `brigalow-net`.
2. **Make the site's name work.** The tool makes a private DNS zone named after the site, with the right address in it. Link the zone to your own Azure networks. If you run your own DNS, forward that name to Azure instead. These show the name and the address:

   ```bash
   output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
   output domain; output siteAddress
   ```

**Ask them to let your networks reach that one address, on port 443, and nothing else in `brigalow-net`.** A connected network could otherwise try Brigalow's database and key vault. Both still need a password or a role, but nobody else has a reason to knock.

From section 8 on, run the commands from a computer that's on your network, because the site won't answer anywhere else. Use your private ranges with `--allow`, such as `--allow 10.0.0.0/8`. People still sign in with Microsoft in their own browser, so their computers need to reach that. Build pipelines have to run on your network too, on your own agents.

These parts of Azure stay on the internet, and only accept people and systems with a role on them: the image registry, Azure's own management service, the logs, and the endpoint for Microsoft Sentinel if you use it. Section 11 has options that close some of them.

## Build the images

{{setup: 3. Build the images}}

Azure does the building, so you don't need Docker. The first image takes six to eight minutes.

# Prepare the keys and connect Entra ID

## Make the signing keys

{{setup: 4. Prepare the keys and the sandbox}}

**Check it worked.** The key type should say `RSA-HSM`:

```bash
az resource show --subscription "$S" -g "$G" --namespace Microsoft.KeyVault --parent "vaults/$(output vaultName)" \
  --resource-type keys -n script-signing --query properties.kty -o tsv
```

## Connect Microsoft Entra ID

![How Entra ID groups become Brigalow roles](diagrams/entra-setup.png)

{{setup: 5. Connect Microsoft Entra ID}}

## If people are in many groups

Entra ID doesn't list the groups of anyone in more than about 200, so those people get no roles from groups. Big organisations often have some. Brigalow tells them why they can't get in, and the **Users** page says **In too many groups to list** beside their name.

- **For one or two people,** give them roles on the **Users** page. That works for every role except **Key custodian**.
- **For everyone,** have Entra ID send only the groups Brigalow uses:

  1. In the Microsoft Entra admin centre, open **Enterprise applications**, then **Brigalow**, then **Users and groups**. Add the four groups, each one in your `--teams` file if you have one (*Administrator Guide*, guide 15), and **each group that a policy names as approvers.** This needs Entra ID P1.
  2. Then change what the app asks for:

     ```bash
     az ad app update --id "$APP" --set groupMembershipClaims=ApplicationGroup
     ```

  3. Ask someone from each group to sign in, and check their roles on the **Users** page.

::: warning
**People have to be in those groups directly.** With this setting, someone in a group that's inside one of the four gets no role. It's the same for a group that a policy names: if it isn't assigned to the app, or somebody is only in it through another group, they can't approve. When you make a policy with a new group, assign that group first. These steps come from Microsoft's documentation, and we haven't tested them ourselves, so try them on your test site first. To go back, use `SecurityGroup` in step 2.
:::

# Protect sign-in

Brigalow trusts Entra ID to decide who someone is, so the rules you set there matter as much as anything in Brigalow.

| Protection | Where | What to set |
|---|---|---|
| **Multi-factor authentication** | Conditional Access | Require it for the Brigalow app. Use phishing-resistant methods, such as passkeys, for administrators, approvers and custodians |
| **Managed computers only** | Conditional Access | Require a compliant device for the Brigalow app |
| **Temporary access** | Privileged Identity Management | Make people *eligible* for the administrator and custodian groups, for a few hours at a time, with a reason |
| **Regular review** | Access reviews | Check all four groups every three months |
| **Know when groups change** | Entra ID's audit log, sent to your SIEM | Alert when anyone joins the administrators, approvers or custodians group. Brigalow can't see these changes |

To add the first two:

1. In the Microsoft Entra admin centre, open **Conditional Access** and choose **New policy**.
2. Under **Users**, choose **All users**, and leave out your emergency access account. Don't choose only the Brigalow groups, because people can also be given roles inside Brigalow.
3. Under **Target resources**, choose the **Brigalow** app.
4. Under **Grant**, choose **Require authentication strength**, then **Phishing-resistant MFA**, and **Require device to be marked as compliant**. If some people can't use a passkey or a smart card yet, make a second policy for them with **Require multifactor authentication**, and never for administrators, approvers or custodians.
5. Set the policy to **Report-only** first. Check in the sign-in logs that it applies to people opening Brigalow, then turn it on.

These need Entra ID P1. Temporary access and access reviews need P2 or Entra ID Governance. Without them, security defaults still give you basic multi-factor authentication.

# Start Brigalow

{{setup: 6. Start Brigalow}}

## Options for the app stage

| Option | What it does |
|---|---|
| `--allow <range>` | Lets a network reach the site. Repeat it for each one. With none, the site isn't public at all |
| `--policies <auto>,<review>` | The names of the two signing policies. The default is `scripts-auto,scripts-review` |
| `--macro-policy <name>` | Another review policy, only for Office files with macros (section 10.7). Needs `--macros`. Without it, they use the one in `--policies` |
| `--program-policy <name>` | The same for programs and installers (section 10.8). Needs `--programs` |
| `--projects <file>` | Lets people upload to more projects, each with a key and policies of its own (section 12) |
| `--project-gone <name>` | Says that you mean to take a project out of that file. Use it once, then take it out. Repeat it for another one |
| `--teams <file>` | Groups that give people a role in one project only (*Administrator Guide*, guide 15) |
| `--tsa <folder>` | Turns on timestamps. Repeat it for a second service, up to four. They're asked in that order |
| `--sentinel` | Sends the audit log to Log Analytics |
| `--sentinel-workspace <ID>` | Sends it to another workspace, such as your security team's (section 11.8) |
| `--email-from <mailbox>` | Sends email from that mailbox. Add `--time-zone` if you aren't on Sydney time |
| `--email-tenant <ID>`, `--email-app <ID>` | Needed only if the mailbox is in another tenant |
| `--threat-feeds <file>` | Compares uploads with threat lists |
| `--pipelines <file>` | Lets build pipelines you name sign in without a password (*Administrator Guide*, section 12) |
| `--macros` | Accepts Word, Excel and PowerPoint files with macros (section 10.7) |
| `--programs` | Accepts programs and installers: `.exe`, `.dll`, `.ocx` and `.msi` files (section 10.8) |
| `--without-review <choice>` | What can be signed with no person reading it: `nothing`, `plain` or `reports`. The command in section 8 has `nothing`, so a person reads every script to begin with. If it's never been set, it's `plain`. SOP 22 changes it |
| `--windows-sandbox` | Also tries scripts on Windows, when the Linux sandbox can't fully try them or a person has to read them. SOP 23 has the steps |
| `--lock-after <1-60\|off>` | Locks an idle browser session after this many minutes, signs people out of Entra ID too, and records client network addresses in the audit log. Default is `15` on a new site (off on sites from before 1.109 until set) |
| `--second-person <on\|off>` | Requires a second administrator to confirm new policies and a second key custodian to activate a key. Default is `off` |
| `--marking <choice\|off>` | Shows a protective marking (`unofficial`, `official`, `official-sensitive`, `protected`) on pages and spreadsheets. Default is `off` |
| `--revocation-list <url>` | Checks whether your authority has revoked a signing certificate, using up to 8 HTTP or HTTPS CRL addresses. Off by default |
| `--checks-at-once <1-20>` | How many uploaded files are checked at the same time. Default is `6` |
| `--gb-a-day <1-1000>` | How much one person or build can upload in a day, in GB. Default is `5` |
| `--turn-off <options>` | Says that you mean to leave out options you had last time. Use it once, then take it out |
| `--support-name`, `--support-email`, `--support-phone`, `--support-url` | Shows people where to get help, on every page |
| `--logo <file>` | Shows your organisation's logo on every page. A PNG or SVG file, 256 KB or less |
| `--webhook <address>` | Tells another system of yours when something happens. Store its key first, with `--stage webhook-key`. A message that doesn't arrive is tried again for a day, so that system has to ignore repeats. `docs/guides/webhooks.md` has the steps |
| `--webhook-events <list>` | Which events it gets. The default is all of them |
| `--artifact-signing <file>` | Adds Azure Artifact Signing |

::: danger
Every run of the `app` stage starts from nothing, so keep the full command in the `app-command` file, change it there, and always run it from there.

**If an option was there last time and isn't now, the command stops.** It says what you'd lose, and changes nothing. If you mean to turn something off, name it once with `--turn-off`, such as `--turn-off macros`, then take that out of the file again. The tool remembers what's on in `state.json`, in your private folder.

Four options are exceptions: `--without-review`, `--lock-after`, `--second-person` and `--marking`. Each stays as it was until you choose again, so leaving one out won't turn off a protection you turned on earlier. `--checks-at-once` returns to `6` if you leave it out.
:::

# Give the key a certificate

{{setup: 7. Give the script key a certificate}}

Then add the two signing policies.

{{setup: 8. Say who approves what}}

# Check it works

## Checks to do before you tell anyone

You need two accounts: one that can submit and one that can approve. Add them to the groups from section 6.2, or give them roles on Brigalow's **Users** page.

| Check | How | You should see |
|---|---|---|
| It's healthy | Open `/healthz` | `"status":"ok"` |
| Strangers are kept out | Open the site from a phone on mobile data | Access denied. With `--internal`, the page doesn't load |
| A person reads every script | Upload one that only prints text | **Needs review**, and "Your organisation has a person read every script" |
| A risky script waits | Upload `Restart-Service Spooler` | **Needs review** |
| You can't approve your own | Open it as the person who uploaded it | No approve button, and a reason why |
| Someone else can | Sign in as a different approver | It's signed after they approve |
| A rejection explains itself | Reject one with a reason | The author sees the reason, name and time |
| A dangerous script is blocked | Upload the test script below | **Blocked**, naming the line |
| Windows accepts it | Run a signed script on a computer that trusts your certificate | `Valid`, and it runs |
| Windows notices changes | Add a space to a signed script and check it | `HashMismatch` |
| The vault's log is recording | Wait 20 minutes after the install. In the workspace, choose **Logs** and run `AZKVAuditLogs` | Entries with addresses in Brigalow's own network. They start with `10.60.` unless you chose another with `--network` |

This is what a signed script looks like:

![A signed script, ready to download](images/signed.png)

This is what you see when you check it and run it on Windows 11:

![Windows says a signed script is valid, and runs it](../proof/group-policy/check-and-run.png)

This test script is safe, because the address doesn't exist, but Brigalow should block it:

```powershell
Invoke-Expression (Invoke-WebRequest "https://example.invalid/setup.ps1").Content
```

![A blocked script. The page names the line that caused it](images/blocked.png)

## Add timestamps

Without timestamps, every signature stops working when the certificate expires.

1. Choose a timestamp service that uses HTTPS and always signs with the same certificate. Sectigo's works. Microsoft's switches between several, so Brigalow refuses it.
2. Make a folder in `$W` with three files:

   | File | Contents |
   |---|---|
   | `url` | The service's HTTPS address |
   | `signer.pem` | The certificate it signs with |
   | `root.pem` | The root that certificate leads to |

   Each `.pem` holds one certificate and nothing else.
3. Add `--tsa "$W/<folder>"` to `$W/app-command` and run it.
4. Create two new policies with `"timestamp": "required"`, and add `--policies` with their names.

**Name a second service as well.** If the only one is away, files wait, and what builds send fails.

1. Choose another provider. Two addresses of one provider are often away together.
2. Make a second folder with the same three files, and add `--tsa` again, after the first: `--tsa "$W/<folder>" --tsa "$W/<second folder>"`. Run `app-command`.
3. If a firewall limits what Brigalow can reach, have the new address allowed. Otherwise you only find out when the first one is away.
4. Make sure your computers trust the second service's root certificate too.

Brigalow asks the first one, and the next one when it doesn't answer. The **Audit log** says which service each timestamp came from. `docs/guides/timestamps.md` in the repository says how to try the second one, and what to do if a service answers wrongly.

## Send the audit log to Microsoft Sentinel

![How audit entries reach Microsoft Sentinel](diagrams/azure-logging.png)

Brigalow signs in as its managed identity and sends each entry to a **data collection endpoint**. A **data collection rule** checks who's sending, then puts it in the table. There's no password or key.

1. Add `--sentinel` to `$W/app-command` and run it. This creates the endpoint, the rule and a table called `Brigalow_CL`, and gives only Brigalow permission to use the rule.
2. In the Azure portal, turn on Microsoft Sentinel for the workspace.
3. In Brigalow, open **Sentinel** and choose **Send a test entry**.
4. In the workspace, choose **Logs** and run:

   ```kusto
   Brigalow_CL | where Action == "siem.tested"
   ```

It can take a few minutes the first time.

![The Sentinel page once it's connected](images/siem.png)

## Send email

![How a reviewer hears about a script](diagrams/mail-flow.png)

{{email: Set it up in Azure}}

![The Email page once it's working](images/email.png)

## Send email from another tenant

{{email: When the mailbox is in another tenant}}

## Check scripts against threat lists

![How threat lists are used](diagrams/threat-flow.png)

{{threat-lists: Set it up in Azure}}

![The Threat lists page](images/threats.png)

## Accept Office files with macros

People can then upload Word, Excel and PowerPoint files, and a reviewer reads every macro before it's signed.

1. Add `--macros` to `$W/app-command` and run it. Leave it there.
2. On the **Users** page, check who can upload Office files. Anyone who could already upload every type of file can upload these too.

**To have more people approve macros than scripts,** make a policy for them and add `--macro-policy` with its name. Guide 3 in the *Administrator Guide* says how it works.

![The Scripts page when Office files are turned on](images/macro-scripts.png)

::: warning
We've tested signed files in Office 2024, and in Excel in Microsoft 365 Apps. Do the test in SOP 19 with your own version before anyone relies on it.
:::

## Accept programs and installers

People can then upload `.exe`, `.dll`, `.ocx` and `.msi` files of up to 50 MB each. They have to say where each one came from, and a reviewer decides on every one.

1. Add `--programs` to `$W/app-command` and run it. If you use `--macros`, keep that too.
2. On the **Users** page, check who can upload programs and installers. Anyone who could already upload every type of file can upload these too.
3. Do the test in SOP 20 before anyone relies on it.

**To have two people approve each program, and one each script:**

1. On **Policies**, create a policy for uploads such as `programs-review`, with 2 approvers.
2. Add `--program-policy programs-review` to `$W/app-command` and run it. Leave it there. A later run without it stops and tells you, because one person could then approve a program.

The command stops before it changes anything if the name is the automatic policy's, or `--programs` isn't there. It can't see whether the policy exists. **Policies** says so if it doesn't, and programs can't be signed until it's fixed.

![The Scripts page when Office files and programs are both turned on](images/program-upload.png)

::: warning
**Signing programs doesn't stop unsigned ones.** Windows doesn't check a program's signature by itself. In our test, unsigned and altered programs still ran until App Control was on. We saw the same on Windows Server 2025 and Windows 11.
:::

# Get ready for production

![A production design to aim for](diagrams/azure-production.png)

::: warning
**Nobody outside the project has tested Brigalow's security yet.** Arrange an independent test of your own set-up before you rely on it.
:::

::: warning
We've installed and tested the design in section 1. We haven't installed the one in this picture. The templates now have an option for each part that's different, in section 11.2. **Those options are written, and the templates compile, but nobody has deployed them in Azure yet.** Try each one on your test site first.
:::

## Changes you can make now

Run these after the install. They work with the templates as they are.

**Keep database backups for longer:**

```bash
PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --backup-retention 35
```

**Remove the daily limit on logs, and keep them for a year.** With the limit on, Azure stops collecting for the rest of the day once it's reached:

```bash
az monitor log-analytics workspace update --subscription "$S" -g "$G" -n brigalow-logs --quota -1 --retention-time 365
```

**Allow only Australian regions,** with the built-in *Allowed locations* Azure Policy on the subscription.

::: note
Running `deploy --stage azure` again puts the template's own settings back, including the backup and log settings above. The options in section 11.2 are different: they stay as you chose them. You don't need to run it for an ordinary upgrade.
:::

## Options that add to the templates

::: warning
**These options haven't been deployed in Azure yet.** They're written, the templates compile, and our tests check what the tool would send. The steps come from Microsoft's documentation. Use them on a test site first, one at a time, and run the checks in section 10.1 after each.
:::

All of them are off until you choose them. Without them, you get exactly what section 1 describes.

| Option | Stage | What it does | On a site you already have |
|---|---|---|---|
| `--private-registry` | `azure` | The website's image comes from a second registry that's closed to the internet | Yes |
| `--private-monitor` | `azure` | The audit log reaches Azure Monitor through a private address | Yes |
| `--firewall <address>` | `azure` | Everything the website sends out goes through your firewall | Yes, once the networks are connected |
| `--zone-redundant-database` | `azure` | Keeps a second copy of the database in another data centre | Yes, after moving to a bigger size. Australia East only |
| `--database-storage <GB>` | `azure` | More room for uploads: 64, 128, 256, 512, 1024, 2048 or 4096 | Yes. **It can't be made smaller again** |
| `--sentinel-workspace <ID>` | `app` | The audit log goes to your security team's workspace | Yes |

You need **Owner** on the subscription, as you did to install. Add the `azure` ones to that command, such as:

```bash
deploy --stage azure --private-registry --database-storage 128
```

**Each `azure` option stays on until you turn it off.** The tool keeps your choices in `state.json`, in your private folder, and lists them each time. Store the folder again afterwards. If the folder doesn't know about something that Azure has, the tool stops and changes nothing. To turn one off, name it once: `deploy --stage azure --turn-off firewall`.

Each run of this stage also gives the database's owner a new password. **If the stage stops partway, Key Vault may have a newer password than the database.** The website goes on working, because it doesn't use that one. Upgrades and other set-up jobs do, and can't sign in. The tool says so when it happens. Fix what it names, then run the same command again until it says `created`.

**What nobody knows yet,** because these options haven't been deployed:

- whether a site on the internet still answers visitors once its outbound traffic goes to a firewall. Nothing we found in Microsoft's documentation says it can't
- whether `--private-monitor` works together with `--sentinel-workspace`, when your security team's workspace isn't in Brigalow's private link scope
- how long the new DNS names take to work after `--private-monitor`. Until they do, audit entries wait in Brigalow
- whether Azure keeps your network connections when the template runs again. The tool checks each time
- whether **Log Analytics Contributor** on your security team's workspace is enough for Azure to accept the rule that sends entries there

**Steps in order, if you want them all:**

1. Run the `azure` stage with `--private-registry`, `--private-monitor` and `--database-storage`. For a new site, add `--zone-redundant-database` too.
2. For a new site, carry on with sections 5.4 to 10, and check that it works. For one you already have, run `source "$W/app-command"`.
3. On a site you already have, move the database to a bigger size, then add `--zone-redundant-database`.
4. Have your network team connect the networks and add the firewall's rules. Only then add `--firewall`.
5. Add `--sentinel-workspace` to `$W/app-command` and run it.

## Keep the website's image in a private registry

With `--private-registry`, the template makes a second registry. It's the Premium size, has a private endpoint and a DNS zone, and doesn't accept connections from the internet. The website and the database jobs fetch their images from it.

**The first registry stays, and stays on the internet.** It still refuses anyone without a role or a password. Two things need it:

- **Building images.** `az acr build` runs on Microsoft's computers, outside your network. Microsoft can run builds inside a network, but not in Australia.
- **Sandboxes.** Azure Container Instances can only fetch from a closed registry with a managed identity. Brigalow's sandboxes have none on purpose, because they run files that nobody trusts yet.

If your rules don't allow any registry on the internet, this option doesn't meet them. That needs a change to Brigalow itself, and a decision about giving sandboxes an identity.

1. Run `deploy --stage azure --private-registry`.
2. For a new site, build the images as in section 5.4. Nothing in those commands changes.
3. Run `source "$W/app-command"`, or the next step in section 6 for a new site.

You don't copy anything yourself. Before it starts the website or a database job, the tool has Azure copy that exact image across. Upgrades work the same way as before.

**Check it worked.** This should show an address that ends in `private.azurecr.io`:

```bash
az containerapp show --subscription "$S" -g "$G" -n brigalow --query "properties.template.containers[0].image" -o tsv
```

If the copy is refused, check in the portal that the private registry still has **Allow trusted Microsoft services** turned on.

## Reach Azure Monitor privately

`--private-monitor` makes an Azure Monitor Private Link Scope with a private endpoint and three DNS zones, and adds Brigalow's workspace to it. The `app` stage then adds the data collection endpoint, and closes that to the internet.

1. Run `deploy --stage azure --private-monitor`.
2. Run `source "$W/app-command"`, with `--sentinel` in it.
3. On Brigalow's **Sentinel** page, choose **Send a test entry**. The new DNS names take a while to work, and we don't know how long. Entries wait in Brigalow until they get through.

| What | Afterwards |
|---|---|
| Sending the audit log | Only from Brigalow's network |
| Sending other logs straight to this workspace | Refused from the internet |
| The website's own log and the vault's log | No change. Azure passes them on itself |
| Searching the logs in the portal | No change. It still works from anywhere, for people with a role |

**What it does to the rest of your network.** These DNS zones cover Azure Monitor as a whole, not only Brigalow. The template links them to `brigalow-net` and nothing else, so other networks don't notice. If someone links them to another network, or forwards your DNS through them, everything there uses Brigalow's private endpoint to reach Azure Monitor.

**If your organisation already has a private link scope, talk to its owners first.** Microsoft allows one for each network, and recommends one for all networks that share DNS. Use theirs instead of this option, and ask them to add the workspace `brigalow-logs` and the endpoint `brigalow-dce` to it. Running the `app` stage opens the endpoint to the internet again in that case, because the tool doesn't know about their scope.

## Send outbound traffic through your firewall

`--firewall` adds a route table to the website's subnet, so everything that leaves for the internet goes to your firewall's private address. The sandbox has no way out, so it doesn't need one. The database's subnet is left alone, because Microsoft doesn't support sending its storage traffic through a firewall.

The template doesn't make the firewall, or connect the networks. Your network team does both.

1. Make the site without `--firewall`, and check that it works.
2. Have your network team connect `brigalow-net` to the firewall's network with peering, in both directions. On Brigalow's side, **Allow forwarded traffic** has to be on.
3. Have them allow the addresses below, from Brigalow's network range.
4. Run `deploy --stage azure --firewall 10.0.1.4`, with your firewall's private address. The tool stops if no connected network has that address, because the site would lose its way out.
5. Do the checks in section 10.1 again, and send a test entry and a test email if you use them. Then look for anything the firewall refused.

| Allow, on port 443 | Why | When |
|---|---|---|
| `login.microsoftonline.com`, `*.login.microsoftonline.com`, `login.microsoft.com`, `*.login.microsoft.com`, `*.identity.azure.net` | Sign-in, and Brigalow's own identity | Always |
| `management.azure.com` | Starting sandboxes | Always |
| `mcr.microsoft.com`, `*.data.mcr.microsoft.com`, `packages.aks.azure.com`, `acs-mirror.azureedge.net` | Azure Container Apps needs these itself | Always |
| Your registry's address, from `output registryServer`, and `*.blob.core.windows.net` | The website's image | Unless you use `--private-registry` |
| `*.ingest.monitor.azure.com` | The audit log | With `--sentinel`, unless you use `--private-monitor` |
| `graph.microsoft.com` | Email | With `--email-from` |
| Each of your timestamp services | Timestamps | With `--tsa` |
| Your certificate authority's web server. **Often port 80** | Its list of revoked certificates | With `--revocation-list` |
| The address in your Artifact Signing file | Signing | With `--artifact-signing` |
| Your threat lists, your webhook, and your build system's public keys | Each of those | If you use them |

*Every connection*, in `docs/assurance/connections.md`, says what stops if you block each one. Key Vault and the database aren't in the table, because Brigalow reaches them inside its own network.

**Don't have the firewall open the encrypted traffic** to sign-in, Azure's management address, Azure Monitor or Artifact Signing. Brigalow can't be told to trust your firewall's certificate for those.

**If people reach the site from your own network,** traffic has to take the same path in both directions. Answers to networks that are peered directly go straight back. Answers to anywhere further away, such as an office behind a VPN, now go to the firewall. Have your network team send the requests through it too, or the firewall drops the answers.

**If the site stops,** run `deploy --stage azure --turn-off firewall`. That takes the route away. If that run stops partway, run `deploy --stage azure` again and it finishes the job.

**If your network team has put a route table of their own on the website's subnet,** the tool leaves it there and says so. A subnet can only have one, so `--firewall` stops instead of replacing theirs. If theirs already sends traffic to the firewall, you don't need the option.

**Each time you run the `azure` stage,** the tool checks that the connections to your other networks are still there, even if the stage failed. If one has gone, it names it, and goes on naming it each time until it's back. If your network team took it away on purpose, add `--connection-gone <name>` once.

## Keep a second copy of the database

With `--zone-redundant-database`, Azure keeps a standby copy of the database in another data centre in Australia East, and switches to it if the first one fails. Microsoft says that usually takes one to two minutes. Australia Southeast doesn't have separate zones, so the tool refuses it there.

**This protects the database and nothing else.** Brigalow still runs as one copy, and the site is down while the database switches. Keep your backups too, because a mistake reaches both copies straight away.

The small size in the template can't have a second copy, so this uses General Purpose, `Standard_D2ds_v5`. If you've chosen a bigger one, the tool keeps it. You pay for two servers.

- **For a new site,** add the option to the `azure` stage.
- **For a site you already have,** move the database first. The site stops for a few minutes:

  ```bash
  PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
  az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --tier GeneralPurpose --sku-name Standard_D2ds_v5
  deploy --stage azure --zone-redundant-database
  ```

- **For a site that has moved to a restored database (SOP 15),** the template doesn't know the one in use, and a restore never brings the second copy. Run the first two lines above, then this instead of the third:

  ```bash
  az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --zonal-resiliency Enabled
  ```

**`--zonal-resiliency` needs version 2.87.0 or later of the Azure CLI.** `az version` shows yours. Older ones call it `--high-availability`, with `ZoneRedundant` or `Disabled` after it. The tool looks at your version before it shows you a command.

To turn it off, remove the second copy first, then run the stage. That also puts the small size back, and the site stops for a few minutes again. On a site that has moved to a restored database, the last line only makes the tool forget the choice, and that database stays the size it is:

```bash
PG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("database_server") or sys.argv[2].split(".")[0])' "$W/state.json" "$(output databaseHost)"); echo "$PG"
az postgres flexible-server update --subscription "$S" -g "$G" -n "$PG" --zonal-resiliency Disabled
deploy --stage azure --turn-off zone-redundant-database
```

## Give the database more room

A program can be 50 MB, and the template gives the database 32 GB. Brigalow keeps every upload unless you choose a period on its **Retention** page. `deploy --stage azure --database-storage 128` gives it more.

**Microsoft says the database keeps running while its storage grows, except when it goes from a smaller size to 4096.** That restarts it, and the site is down until it's back. Do that one when nobody needs the site.

**Azure can't make it smaller again,** so go up one size at a time. The tool refuses a smaller number. If someone has already added storage in the portal, the tool keeps it.

**If you've moved to a restored database (SOP 15),** the template doesn't know that one. The tool stops, and shows the commands that change it directly. What you chose for the first database doesn't apply to the restored one. Each time you run the `azure` stage, the tool says what the restored one still lacks.

## Use your security team's workspace

`--sentinel-workspace` puts the `Brigalow_CL` table in a Log Analytics workspace that your security team already watches. It can be in another resource group or subscription. It has to be in the same region as Brigalow, and the same Entra ID tenant.

1. Ask the workspace's owner for its ID, and for the **Log Analytics Contributor** role on the workspace itself. You don't need a role on its resource group. The command that shows the ID is `az monitor log-analytics workspace show -g <group> -n <name> --query id -o tsv`.
2. Add `--sentinel-workspace "<ID>"` to `$W/app-command`, beside `--sentinel`, and run it.
3. On Brigalow's **Sentinel** page, choose **Send a test entry**. Have your security team look for it in their workspace.

**Whoever runs the `app` stage should have that role each time.** The first run makes the table. Later ones look at it, and leave it alone if it's complete, so how long your security team keeps the entries is up to them. Brigalow itself gets no role on the workspace. It can only use its own data collection rule.

Entries that were already sent stay in the old workspace. Vault and website logs still go to Brigalow's own. If you leave the option out later, the `app` stage stops, as it does for its other options.

## Delete what an option leaves behind

Turning off `--private-registry` or `--private-monitor` doesn't delete anything, and Azure goes on charging for it. **Run the `app` stage first,** so that nothing uses them any more.

For the private registry:

```bash
az network private-endpoint delete --subscription "$S" -g "$G" -n brigalow-acr-link
az acr delete --subscription "$S" -n "$(output registryName)private" --yes
az network private-dns link vnet delete --subscription "$S" -g "$G" -z privatelink.azurecr.io -n net --yes
az network private-dns zone delete --subscription "$S" -g "$G" -n privatelink.azurecr.io --yes
```

For Azure Monitor, take the DNS links away first. Otherwise Brigalow goes on looking for the private address:

```bash
zones="privatelink.monitor.azure.com privatelink.oms.opinsights.azure.com privatelink.ods.opinsights.azure.com"
for z in $(echo $zones); do az network private-dns link vnet delete --subscription "$S" -g "$G" -z "$z" -n net --yes; done
az network private-endpoint delete --subscription "$S" -g "$G" -n brigalow-monitor-link
for z in $(echo $zones); do az network private-dns zone delete --subscription "$S" -g "$G" -n "$z" --yes; done
for r in workspace collector; do
  az monitor private-link-scope scoped-resource delete --subscription "$S" -g "$G" --scope-name brigalow-monitor -n "$r" --yes
done
az resource delete --subscription "$S" -g "$G" --resource-type Microsoft.Insights/privateLinkScopes -n brigalow-monitor
```

## What to know about availability

Brigalow runs as **one copy**. It doesn't support two.

| If this happens | People will notice | Signed files already on computers |
|---|---|---|
| You upgrade or change a setting | Anyone partway through signing in has to start again | Keep working |
| The container stops | The site is down until Azure restarts it | Keep working |
| The database stops | The site is down | Keep working |
| The vault can't be reached | No new signatures. If Brigalow restarts in that time, it doesn't start until the vault is back. Azure keeps trying, and can take a few minutes to notice | Keep working |
| One project's key is turned off in the vault, and another's works | That project's files wait for up to a day. The others go on as usual, also after a restart | Keep working |
| Entra ID is down | Nobody new can sign in | Keep working |

Computers never contact Brigalow to check a signature, so an outage stops new signatures and nothing else.

## Sign-off before real use

| Item | Done by | Date |
|---|---|---|
| Independent security review of this set-up | | |
| Real certificate loaded, and the test one not trusted anywhere in production | | |
| At least two administrators and two approvers | | |
| Conditional Access on, and tested | | |
| Nobody has a role that opens the vault, and alerts are set for changes to its roles and network | | |
| Backups set, and a restore practised (SOP 15) | | |
| Audit log reaching the SIEM (section 10.3), with alerts (*Administrator Guide*, guide 6) | | |
| Emergency key procedure read by everyone who'd do it (SOP 9) | | |
| If you'll sign programs, App Control on and tested on your own computers | | |
| Private folder kept where only Azure operators can change it, and other copies deleted | | |
| How long to keep uploads agreed with the records team | | |

# Finish, and come back later

## Finish the installation

{{setup: 9. Finish}}

## Open a working session

{{setup: Open a working session}}

## Let more teams upload

A new installation has one project that people can upload to. This adds others, each with its own key, policies and choices. What you set up for the first one stays as it is. We haven't tried this in Azure yet, only against a stand-in for it.

**This is how you get from one team to three:**

1. As an administrator, open Brigalow's **Overview** and choose **Create a project** for each new team. Copy the project ID from its page.
2. In your private folder, write `projects.json`. It has an entry for each project **besides the first one**:

   ```json
   [
     {
       "name": "payroll",
       "project": "22222222-2222-4222-8222-222222222222",
       "auto_policy": "payroll-auto",
       "review_policy": "payroll-review",
       "without_review": "plain"
     },
     {
       "name": "finance",
       "project": "33333333-3333-4333-8333-333333333333",
       "auto_policy": "finance-auto",
       "review_policy": "finance-review",
       "without_review": "nothing",
       "programs": true,
       "program_policy": "finance-programs"
     }
   ]
   ```

   | Field | What it is |
   |---|---|
   | `name` | A short name for you and the tool: small letters, numbers and dashes, 40 at most. The key is called `script-signing-` and this name. You can change it later, and the key keeps its name |
   | `project` | The project's ID, from its page |
   | `auto_policy`, `review_policy` | The names that its two policies will have. Put the project's name in them, so that nobody mixes them up. They may be the same as in another project |
   | `without_review` | What's signed with no person reading it: `nothing`, `plain` or `reports`. You always have to say which |
   | `macros`, `programs` | `true` to accept Office files with macros, or programs and installers. Without them, this project doesn't, whatever the first one does |
   | `macro_policy`, `program_policy` | Another review policy, only for those files. Leave them out to use `review_policy` |

   There can be 30 projects at most.

3. Open a working session, add `--projects "$W/projects.json"` to `$W/app-command`, and run it. Leave it there:

   ```bash
   source "$W/app-command"
   ```

   It makes a key for each new project in the vault, starts the site with the new settings, and ends with a list like this:

   ```text
   People can also upload to 2 projects besides the first one:
     payroll (22222222-2222-4222-8222-222222222222)
       Policies: payroll-auto and payroll-review. Signed with no person reading them: plain scripts that only read, calculate or print
       Key: script-signing-payroll, with this ID for the Keys page: 0b9c61f4-…
   ```

4. **Store the private folder again.** `state.json` has the keys' IDs now, and nothing else does until somebody adds the keys in Brigalow.
5. For each project, a key custodian opens **Keys**, chooses **Add a key** for that project, and gives the ID from the list. Then they get it a certificate and activate it, as in section 9.
6. An administrator makes each project's policies on **Policies**, with its key and exactly the names in the file.
7. Give people their roles in each project (*Administrator Guide*, guide 15). Groups can go in with `--teams` in step 3.

**Between steps 3 and 6,** Brigalow doesn't take files for a new project, because they couldn't be signed. People there read that on their **Scripts** page, and who has to do what first. **Policies** lists each project that isn't ready, with the policies it's waiting for. If one of those names is wrong, correct it in `projects.json`. For the first project, it's `--policies`. Other projects go on as before.

**Check it worked.** Somebody in each team uploads a harmless script and downloads the signed copy. Nobody in another team sees it.

**To add one later,** put another entry in the file and do the same. The keys that are there already aren't touched.

**To take one out,** let the files that wait there be decided first. Take its entry out of the file, and add `--project-gone <name>` to the command for this one run. Without that, the tool stops and changes nothing, because a line that's deleted by accident would stop a team's uploads. Nobody can upload there any more, and its key is disconnected. People still see what was sent, and can download it while the key is active on **Keys**. The key stays in the vault, and the tool remembers it: if the project comes back, it has the same key. To take all of them out, leave `--projects` out and add `--turn-off projects` once.

**When a team's certificate ends,** replace its key with SOP 8 and `--for-project <name>`.

::: warning
**To stop a team's key, disable it on Keys, and not in the vault.** If it's off in the vault, that team's files wait for up to a day and then fail. Brigalow still starts, as long as another project's key works, and the other teams go on signing. **With only one project, it doesn't start.** The *Administrator Guide*, guide 14, says who sees what. We've tried this against a stand-in for the vault, and not in Azure.
:::

**What the tool refuses, before it changes anything:** two entries with the same project or name, the first project's ID, something that isn't an ID, one policy for two things that can't share it, a field it doesn't know, more than 30 projects, and a key's name that the vault has and your private folder doesn't know. That last one usually means that the folder is an older copy.

**What it can't know** is whether the project and the policies exist. If the ID of a project is wrong, the site starts all the same, and nothing in its log says so. The team finds no way to upload. **Policies** says that no project has that ID, and **Users** may show it in place of a name. Compare it with the one on the project's page. Correcting it counts as taking a project out, so add `--project-gone` with its name for that one run. The corrected project gets a new key, with a number after its name.

**A team's build pipelines** go in `pipelines.json` under `projects` (*Administrator Guide*, guide 12).

Azure Artifact Signing is only for the first project. The others sign with keys in the vault.

# Upgrade

Always upgrade the test site first.

{{setup: Upgrading}}

**Check it worked:**

1. Open `/healthz`. It should say `"status":"ok"`.
2. Upload a harmless script. If a person reads every script, check that it's signed after someone approves it. Otherwise, check that it's signed by itself.
3. If you use Sentinel, check that its page says **Up to date**.
4. If you've turned on Office files or programs, check that the upload form on the **Scripts** page still offers them.

## If an upgrade goes wrong

If the new version doesn't start, Azure keeps the old one running. Fix the setting it's complaining about and run the command again. **If the upgrade changed the database, do that straight away,** because the old version can't start again once it stops. The messages are in Log Analytics:

```kusto
ContainerAppConsoleLogs
| where ContainerAppName == "brigalow"
| top 50 by TimeGenerated desc
| project TimeGenerated, Log
```

The command waits for the new version, and says so if it hasn't started after five minutes.

If the new version runs but isn't right, SOP 14 says how to go back. An older version refuses to start on a database that's been updated, so that can mean going back to a copy of the database too.

# Remove Brigalow

::: danger
This deletes the uploaded files, decisions and audit log. Download the audit log as evidence first, and check with your records team.
:::

1. If you're stopping for good, change your Windows computers first, in the order that *Take signing away again* gives in the *Administrator Guide*, guide 9. **Don't start with the certificate.** While `AllSigned` or App Control is on, taking it away stops every script and program you signed.
2. Delete both resource groups:

   ```bash
   az group delete --subscription "$S" -n "$G-sandbox"
   az group delete --subscription "$S" -n "$G"
   ```

3. In Entra ID, delete the **Brigalow** app registration and the four groups.

The vault can be recovered for 90 days after you delete it, and nobody can remove it for good before then. To install Brigalow again in that time, use a different resource group name, because the vault's name comes from it.

# When something goes wrong

{{setup: If something goes wrong}}

More problems that come up during an install:

| What you see | What to do |
|---|---|
| The tool says that **The last run had these in the --projects file** | An entry is missing from `projects.json`. Put it back. If you meant it, see section 12 |
| The tool says that the vault has a key that `state.json` **doesn't know** | Your private folder is probably an older copy. Get the newest one. If there's none, give the project another name in `projects.json`, and it gets a new key |
| A new project's **Scripts** page says that files **can't be signed here yet** | Its key or its policies aren't there yet. **Policies** says what's missing (section 12) |
| Nobody in a new project can upload, and **Policies** says that **no project has the ID** | Its ID in `projects.json` is wrong. Section 12 says how to correct it |
| **Keys** says that a key is **Off where it's kept** | Somebody turned it off in the vault, or deleted it there. Turn it on again, and Brigalow signs what waits (*Administrator Guide*, guide 14) |
| `AuthorizationFailed` in section 5 | You need **Owner**, because the template assigns roles |
| `Waiting for Azure to let` a job read its passwords | Nothing. A new permission can take a few minutes, and the tool tries again by itself |
| Your organisation's name is wrong on every page | In a working session (section 12), run `deploy --stage rename --organisation "The right name"`. It takes about a minute, nothing stops, and the audit log keeps both names. The name on the certificate is separate |
| `entra.json` has the wrong ID, or two roles with the same one | Nothing was changed. Making a group in section 6 failed, or one group was used twice. Look for the group in Entra ID, make it if it isn't there, then run the rest of that step again. Each role needs its own group |
| `--allow` isn't a range, or is part of a bigger one | Nothing was changed. A wrong number after the slash can let in far more than you meant. Write what the message suggests |
| `VaultAlreadyExists`, or a message about a deleted vault | You've installed in this resource group before. Use a different resource group name, or recover the old vault |
| `--work must be a private directory (0700)` | Run `chmod 700 "$W"` |
| Loading the certificate returns 422 | The certificate isn't for this key, isn't for code signing, or has expired. Load the signing certificate first in the list. If the reply says what Brigalow can't check in the certificate, it can't use that authority (section 9) |
| Activating the key returns 409 | The certificates don't lead to `root.pem`. Load them again with every issuing certificate. If `root.pem` was wrong, replace it and run `app-command` first |
| Every script says **Couldn't finish** | Look in the sandbox resource group. The usual causes are a quota for Container Instances or a policy that blocks them. If it's empty, run `az provider register --subscription "$S" -n Microsoft.ContainerInstance --wait` |
| **Waiting to sign**, or "The timestamp service isn't available", on every file | The log names each server Brigalow tried. Use the query in section 13, and look for `host`. Then correct the `url` file you gave `--tsa`, and run `app-command` again |
| Every script waits for review | The checks are being careful. Try one that only prints text |
| Every Office file, program and installer waits for review | Nothing. A person always decides on those |

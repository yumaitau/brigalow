# Azure deployment (Australia)

A small, single-instance deployment of Brigalow, including the script portal. The *Azure Deployment Guide*, section 11, says what to change before real use. `main.bicep` accepts only `australiaeast` or `australiasoutheast`; every regional resource uses that one location. The two private DNS zones are global Azure objects, and hold only the internal addresses of the database and the vault. The options below add more.

| Part | Service |
| --- | --- |
| Signing keys | Key Vault Premium, non-exportable `RSA-HSM` 3072-bit keys, reached with a managed identity |
| Passwords | The same vault, which only Brigalow's own network can reach |
| App | Container Apps, exactly one replica |
| Database | PostgreSQL flexible server, private network only |
| Sandbox | One Container Instance per upload, in a subnet with all outbound traffic denied and no managed identity |
| Images | Container Registry |

To set it up, follow the [step-by-step guide](../../docs/guides/azure-setup.md).

## Options for production

**These are written and the templates compile, but nobody has deployed them in Azure yet.** They're all off by default, and a site without them gets the same resources as before. The *Azure Deployment Guide*, section 11, has the steps, what each one affects and how to undo it.

| Option | Stage | What it adds | Template |
| --- | --- | --- | --- |
| `--private-registry` | `azure` | A second, Premium registry with a private endpoint and no public access. The website and the database jobs fetch from it | `private-registry.bicep` |
| `--private-monitor` | `azure` | An Azure Monitor Private Link Scope for the workspace and the data collection endpoint | `private-monitor.bicep` |
| `--firewall <private address>` | `azure` | A route table that sends the website's outbound traffic to your firewall | `main.bicep` |
| `--zone-redundant-database` | `azure` | A General Purpose database with a second copy in another zone. Australia East only | `main.bicep` |
| `--database-storage <GB>` | `azure` | More storage. Azure can't make it smaller again | `main.bicep` |
| `--sentinel-workspace <ID>` | `app`, with `--sentinel` | The audit table goes in another Log Analytics workspace, in any resource group or subscription in the same tenant and region. `deploy.py` makes the table there itself, so you need Log Analytics Contributor on that workspace and not on its resource group | `sentinel.bicep` |

- **The `azure` stage remembers its options** in `state.json`, under `azure`. Running it again keeps them. `--turn-off <option>` turns one off. If Azure has one that `state.json` doesn't have as on, the stage stops before it changes anything.
- **The two database options only cover the template's own database.** If the site has moved to a restored one, the stage doesn't apply them, and says what the one in use lacks and how to add it. If the first one still has a second copy, that stays until you remove it, and the stage shows how.
- **The first registry stays open to the internet,** with a role or password needed. `az acr build` runs outside the network, and Azure Container Instances can only use a closed registry with a managed identity, which a sandbox mustn't have. `deploy.py` copies each image across by its digest with `az acr import`.
- **`--firewall` needs a connected peering first.** Your network team makes that, and the firewall's rules. [Every connection](../../docs/assurance/connections.md) is the list of what Brigalow needs, and the guide adds what Azure Container Apps needs. Somebody else's route table on the website's subnet is left there, never replaced.
- **Connections to other networks are checked after each run,** even one that failed. `state.json` remembers one that's missing until it's back, or until you say `--connection-gone <name>`.
- **None of this makes Brigalow highly available.** It still runs as one copy.

## Choosing a signer

| | Key Vault HSM key (default) | Azure Artifact Signing (optional) |
| --- | --- | --- |
| Where it signs | Australia | Overseas. No Australian region offers it; Japan East is the closest |
| What signing sends outside Australia | Nothing, unless you add a timestamp service | The digest being signed, never the file |
| Certificate | From your own CA. You renew it | From Microsoft, replaced about once a day |
| Works with PowerShell `AllSigned` | Yes | [Not practically](../../docs/script-portal.md#artifact-signing-and-allsigned) |
| Trusted by | Computers where you install your CA | Private profile: computers where you install its root. Public profile: Windows, once Microsoft has validated your organisation |

### Add Artifact Signing

1. Create the account and give yourself the `Artifact Signing Identity Verifier` role on it:

   ```bash
   az provider register --subscription <subscription> -n Microsoft.CodeSigning
   az artifact-signing create --subscription <subscription> -g <group> -n <account> -l japaneast --sku Basic
   ```

2. In the Azure portal, open the account and complete **Identity validations**. Microsoft doesn't allow this step from the command line.
3. Create one certificate profile per purpose. Portal uploads and files signed by their digest can't share one. A Basic account allows one profile of each type.
4. Give the app's managed identity the `Artifact Signing Certificate Profile Signer` role on each profile.
5. Run the `app` stage with `--artifact-signing` and `--tsa`, then register each profile as a key and create policies with `"timestamp": "required"`.

### Add timestamps

`--tsa` takes a folder with three files: `url`, `signer.pem` and `root.pem`. Each `.pem` holds one certificate and nothing else, or the new version won't start and the old one keeps running. The service must use HTTPS and always sign with the same certificate. Sectigo's works. Microsoft's rotates between several certificates, so Brigalow refuses it.

**If that service is away, nothing that needs a timestamp can be signed.** Repeat `--tsa` with another folder to name another service, up to four. Brigalow asks them in that order. Choose another provider, because two addresses of one are often away together. [How to choose one, and what you'll see](../../docs/guides/timestamps.md).

### Check for a revoked certificate

Add `--revocation-list` with the web address of your certificate authority's list of revoked certificates, once for each list. Brigalow then signs nothing with a certificate that's on it, and files wait if it can't get a current list. The app has to be able to reach that address. The *Administrator Guide*, guide 4, says what people see.

### Replace the signing key

Start two months before its certificate ends. Both keys work side by side, so nobody has to stop signing:

1. `--stage new-key --key-name script-signing-2027-02` makes the new key in the vault and prints its ID. Then run the `app` stage to connect it.
2. Add it on the **Keys** page, get its certificate, and create two policies with it, and one more for each of `--program-policy` and `--macro-policy` if you use them. Take as long as you need.
3. Run the `app` stage with the new names in `--policies`, and in those two. New uploads now use the new key.
4. `--stage finish-key`, then the `app` stage, disconnects the old one.

SOP 8 in the [operating procedures](../../docs/documents/Brigalow-Standard-Operating-Procedures.pdf) has every step, including what to do on Windows. [What happened when we rehearsed it](../../docs/proof/key-change/README.md)

### Send the audit log to Microsoft Sentinel

Add `--sentinel` to the `app` stage. Brigalow signs in as its managed identity and sends entries to a data collection endpoint. A data collection rule then puts them in a `Brigalow_CL` table in the same Log Analytics workspace, in Australia. No other identity is given permission to use that rule. See [the SIEM guide](../../docs/guides/siem.md).

### Accept Office files with macros

Add `--macros` to the `app` stage to accept [Office files with macros](../../docs/script-portal.md#office-files-with-macros). Rebuild the sandbox image first, or none of them will finish.

**Keep it in the command you save.** Every `app` run starts from nothing. A later one without `--macros` stops and tells you, unless you add `--turn-off macros`.

### Accept programs and installers

Add `--programs` to the `app` stage to accept [`.exe`, `.dll`, `.ocx` and `.msi` files](../../docs/script-portal.md#programs-and-installers) of up to 50 MB each. First, in this order:

1. Rebuild both images.
2. Run `--stage migrate`. Programs need database migration 19.

[Upgrading](../../docs/guides/azure-setup.md#upgrading) has the commands. Keep `--programs` in the command you save, for the same reason as `--macros`.

### Have two people approve programs or macros

By default, one review policy covers everything a person has to approve. To give programs or Office files another one:

1. Create it on the **Policies** page, for uploads and with the number of approvers you want.
2. Add `--program-policy <name>` or `--macro-policy <name>` to the `app` stage, and keep it in the command you save.

They need `--programs` and `--macros`. Files that were waiting already keep the rule they had.

### Send email

Add `--email-from <mailbox>` to the `app` stage, with `--time-zone` if you aren't on Sydney time. Brigalow sends as its managed identity, so there's no password. An Exchange administrator has to allow it first. If the mailbox is in another tenant, add `--email-tenant` and `--email-app` too. See [the email guide](../../docs/guides/email.md).

### Check uploads against threat feeds

Add `--threat-feeds <file>` to the `app` stage. A feed's password goes into Key Vault with the `feed-password` stage. See [the threat list guide](../../docs/guides/threat-lists.md).

### Let build pipelines sign in without a password

Add `--pipelines <file>` to the `app` stage. The file says exactly which repository, branch and workflow to trust, and `deploy.py` refuses a GitHub rule that leaves any of those out. See [the pipeline guide](../../docs/guides/pipelines.md).

### Show people where to get help

Add `--support-name "IT Service Desk"` to the `app` stage, with any of `--support-email`, `--support-phone` and `--support-url`. It appears on every page.

## Signing in

People open the site's address and choose **Sign in**, which uses Microsoft Entra ID. Brigalow remembers the name and login Entra sends, to show who uploaded or approved what. You can also let them use an Azure CLI they're already signed in to, which helps when a passkey won't work in the browser at hand:

1. In the app registration, set the access token version to 2, add a delegated scope called `cli`, and authorise the Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`) for it.
2. Add `"cli_scope": "cli"` to the file you pass as `--entra`, then run the `app` stage.
3. Exchange a token for a session:

```bash
az account get-access-token --subscription <subscription> --scope api://<client-id>/cli --query accessToken -o tsv \
  | sed 's/^/header = "Authorization: Bearer /; s/$/"/' \
  | curl --fail --silent --config - --request POST --cookie-jar session.txt https://<brigalow>/auth/<org>/entra/cli
```

`session.txt` works like a password for up to an hour, or until nobody has used it for 15 minutes if the site locks sessions. Keep it private and delete it when you finish. The same roles apply as in the browser. The Azure CLI reuses its token until it expires, so a group change can take about 90 minutes to reach new sign-ins.

## Where the secrets are

All of them are in Key Vault. `deploy.py` makes the passwords in memory and pipes them to Azure, so none is shown, saved on your computer or put in a command.

| Secret | In the vault as | Who may read it |
| --- | --- | --- |
| Signing keys | `script-signing`, `file-signing` | Nobody. Brigalow can only ask the vault to sign |
| Website's database password | `db-app-password` | Brigalow, and database set-up jobs |
| Database owner's password | `db-owner-password` | Database set-up jobs only. Brigalow can't read it |
| Password that fetches the sandbox image | `sandbox-registry-password` | Brigalow |
| Each threat feed's password | `threat-feed-<name>` | Brigalow |
| The key that signs webhook messages | `webhook-key` | Brigalow |

Everything else signs in with a managed identity and has no password: the vault, the audit log, email, the image registry and Azure itself.

How the vault is protected:

- **It's closed to the internet.** Brigalow reaches it through a private endpoint. Azure Resource Manager can still add keys and secrets, for people with a role that allows it, but can't read secrets back.
- **Nobody is given a role that opens it,** including the person who runs the templates.
- **Nothing in it can be deleted for good** for 90 days, by anyone.
- **Every use is logged** in the Log Analytics workspace: who, what, when and from which address. Azure takes about 20 minutes to start recording after the first install, and keeps nothing from before that.

An Azure **Owner** can still give themselves access, and anyone who can change the container app can change what it runs. Keep those roles few and temporary, and alert on changes to them.

| To change | Run |
| --- | --- |
| The website's database password and the sandbox image password | `--stage passwords`, then the `app` stage straight afterwards |
| The database owner's password | `--stage azure`. It also puts the template's other settings back, and keeps the options above |
| A threat feed's password | `--stage feed-password --feed "<name>"`. No restart needed |

## What each identity can do

**Brigalow's own identity** can:

- Read and sign with keys in this one vault, through a role made for it. Azure's own `Key Vault Crypto User` role can also change keys and back them up, so we don't use it.
- Read its own passwords, one by one. It has no access to the vault's other secrets.
- Pull images from this one registry, and from the private one if you add it.
- Create and delete container instances in the separate sandbox resource group.
- Join containers to the sandbox subnet, and nothing else on the network.
- Add entries to the audit table, if you use `--sentinel`.
- Send email from one mailbox, if an Exchange administrator allows it.

It can't create, import, export or delete keys.

**The set-up identity** is used by database jobs, which are deleted as soon as they finish. It can fetch images and read the two database passwords. Azure uses it to start the job, and code inside the job can't use it.

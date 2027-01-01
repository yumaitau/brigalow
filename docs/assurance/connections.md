# Every connection

What Brigalow 1.122 connects to, whether you can turn it off, and what stops if you do. **Nothing connects to a server that belongs to Brigalow's makers.** There's no licence check, no usage report and no update check.

## While it runs

| Connects to | Why | Needed? | If you turn it off |
| --- | --- | --- | --- |
| Your identity provider | Sign-in, and the keys that prove its answers | Yes. The Azure tool sets up Entra ID. Elsewhere, any OpenID Connect provider that gives groups | Nobody can sign in |
| PostgreSQL | Everything Brigalow stores | Yes. On Azure it has no public address | The site is down |
| Azure Key Vault, through a private address | Signing, and passwords | On Azure. With Docker or Helm, your HSM does this | Nothing can be signed |
| Azure's management address | Starting a sandbox for each script | On Azure | Uploads can't be checked |
| The sandbox, inside the network | Sends the file, gets the result. **The sandbox itself can't connect to anything** | For uploads | The same |
| Azure Monitor | The server's own log, and the vault's | On in the template | You lose those logs |
| Your registry | The images you built | When Brigalow starts, and for every check | Uploads can't be checked, and Brigalow can't start again |
| Timestamp service. There can be up to four, and **each is a connection of its own** | Shows when a file was signed. The second is asked when the first doesn't answer, and so on | Off at first | **Signatures stop working when the certificate ends.** If you block only the second one, nobody notices until the first one is away ([guide](../guides/timestamps.md)) |
| Your certificate authority's web server | Gets its list of revoked certificates, about once an hour. Nothing is sent. It's often plain `http`, because the list itself is signed | Off at first. Needed once it's on | Brigalow goes on signing with a certificate that your authority has revoked. If the server is away, it uses its last copy until that runs out, and then files wait |
| Azure Artifact Signing | Another way to sign. Closest region: Japan East | Off at first | Nothing else |
| Microsoft Graph | Email | Off at first | Nobody gets emails or reminders |
| Threat lists you choose | Compares files and addresses. Nothing about your files is sent | Off at first | Files aren't compared with them |
| Your SIEM: Sentinel, Splunk, syslog or HTTPS | A copy of the audit log | Off at first | **You lose the independent copy** |
| Webhooks | Tell another system that something happened. IDs and a time, and no names or file contents ([what's sent](../guides/webhooks.md#what-gets-sent)) | Off at first | Nothing else. If you only block it, messages wait in the database, and Brigalow goes on trying each one for a day |
| Your own checks | Ask another system before signing | Off at first | Nothing else |
| GitHub, GitLab or Azure DevOps | The public keys that prove a build's identity | Off at first | Builds need an API token |

All of these use HTTPS or TLS with certificate checking, apart from your authority's list and the ones in the next table. Brigalow ignores proxy settings. **If your firewall opens TLS to look inside,** the connections to Key Vault, Azure's management address, Artifact Signing and Sentinel need an exception, because there's no setting to trust your firewall's certificate for those.

## Inside the installation

| Connection, on Azure | What's different |
| --- | --- |
| Azure's front door for the site to Brigalow | Plain HTTP, inside Azure's environment |
| Brigalow to a sandbox | Plain HTTP. Only Brigalow's own network can reach it |
| Set-up jobs to the database | Encrypted, and the certificate isn't checked. The running site does check it |

## While you install or upgrade

| Connects to | Why |
| --- | --- |
| Entire | The source code. It needs a sign-in. Keep your own copy afterwards |
| Docker Hub, crates.io, Debian | Building the website's image |
| GitHub | PowerShell, for the sandbox's image |
| ClamAV | The list of known malware, which is only renewed when you build that image again (SOP 12) |
| Microsoft's registry | Only for the optional Windows sandbox |
| Azure and Microsoft Graph, from the administrator's computer | Making the resources and the app registration |

**To install it on a network without internet access,** do all of this on a connected computer and carry a folder across. [How to do that](../guides/offline.md).

## In the browser

Pages load nothing from anywhere else. The content policy allows only the site itself. Links to Microsoft and MITRE open when somebody clicks them.

## Limiting what goes out

The Azure template doesn't limit outgoing connections unless you ask it to. `--firewall` sends everything the website sends out to a firewall of yours, and the first table is the list to allow. "Send outbound traffic through your firewall" in the [Azure guide](../documents/source/azure/01-guide.md) has the steps, and the addresses that Azure itself needs. **That option is written and the template compiles, but nobody has deployed it in Azure yet.**

Two more options keep connections off the internet: `--private-registry` for the website's image, and `--private-monitor` for the audit log. They haven't been deployed either. Sandboxes still come from the first registry, which stays on the internet.

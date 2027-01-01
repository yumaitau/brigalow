# A trial installation, from an empty resource group to the worst day

On 29 December 2026 we installed Brigalow in Azure Australia East by following the [set-up guide](../../guides/azure-setup.md), used it as a client would, broke it, and deleted it the same day.

**Version:** `1103eca5`, upgraded during the trial to what became the next release. **Certificate:** the throwaway authority the guide offers.

## What we tested

| What we did | What happened |
|---|---|
| Installed it by the guide, copying its commands | A working site with an active signing key in 28 minutes. Nothing had to be worked around |
| Signed two new test accounts in through Microsoft, in a browser, each with a one-time code | Both got in. Neither was asked for an administrator's approval |
| A developer sent an ordinary script, one that restarts a service, and one that downloads code and runs it | The third was blocked, with the line and how to fix it. The others waited for somebody else. The developer couldn't approve their own |
| A second test account approved two | Signed in seconds. `brig verify` accepted both copies, and refused one we changed afterwards |
| Withdrew a signed script | Nobody could download it, and its page said who stopped it and why |
| Ran `Send-ForSigning.ps1 -Pipeline` as Azure DevOps runs it, with a stand-in for Azure DevOps's identity service | Another branch was refused. On `main`, the build stopped while three files waited. Once they were approved, the next build passed and collected all three |
| Took the vault's private address away, then tried to upgrade | The upgrade stopped before changing anything, and the site kept running |
| Took away Brigalow's permission to use the key | `/healthz` said so within 40 seconds, and nothing was signed. The reviewer and the developer saw why. Running `deploy --stage azure` again repaired it in 3 minutes |
| Upgraded | 3 minutes. The site answered all 92 checks we made while it ran |
| Gave it a setting it can't start with | The tool said so. The old version kept answering |
| Restored the database, and moved the site to the copy | 7 minutes to restore, and 5 and a half to move. A script withdrawn before the backup was still withdrawn, one sent after it was gone, and a new one was signed |
| Went back to the earlier version, on the first database | 6 minutes |
| Installed a second site that isn't on the internet, on another network range | It had no public address. A computer on a connected network was refused until we allowed its range. Then it reached the site, which sent it to Microsoft to sign in |
| Looked at the vault's own log | Every signature it had recorded came from Brigalow's own network |
| Deleted everything | See below |

## What we fixed because of it

- Moving to a restored database, and going back to an earlier version, needed changes by hand that nobody had tried. There's now a command for it.
- The tool said an upgrade was done before the new version was running. If that version never started, nobody would have known. It now waits, and says so.
- A site that isn't on the internet, or on another network range, meant editing the template in several places. Each is now an option.
- A long script could give a reviewer dozens of near-identical findings. They're now one.

## What this didn't test

- **A brand-new subscription.** This one had run Brigalow before. The step that turns on Azure's container service ran, but it was on already.
- **A real certificate authority.** The guide's throwaway one signed the certificate.
- **The real Azure DevOps.** That was [tested on 26 December](../azure-devops/README.md).
- **Signed copies from this trial on Windows.** [Other tests](../windows-lab/README.md) did that, with the same signing code.
- **Signing in and uploading on the site that isn't on the internet.** We checked that it answers, that its key works and that it sends people to Microsoft.
- **Lots of people at once,** and a disaster that takes out the whole region.
- **Security, by an outside company.**

## How we changed the guide's commands

The names had "trial" in them. We also left out the vault's purge protection, so that we could delete the vaults the same day. A real installation has it, and nobody can turn it off.

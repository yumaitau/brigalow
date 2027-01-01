# A clean installation, a restore and an upgrade, by the guides

On 1 January 2027 we installed Brigalow 1.114 in an empty resource group in Azure Australia East, by following the [set-up guide](../../guides/azure-setup.md). Then we lost its database on purpose, and upgraded a second installation from 1.105. We deleted everything the same day.

The people and files were made up. The throwaway authority that the guide offers signed the certificate.

## Installed from the guide

| Step | Time |
|---|---|
| Azure resources | 7 minutes |
| Both images | 12 minutes |
| Certificate authority and settings | 2 minutes |
| Entra ID | 9 seconds |
| Database and site | 7 minutes |
| Key, certificate and the two policies | Seconds, because our own authority signed at once |

That's 28 minutes of waiting, as it was on 29 December 2026. Reading the guide and typing come on top.

Then we sent three scripts:

- **A harmless one was signed.** `osslsigncode`, which isn't ours, accepted the copy, and refused it once we'd changed it.
- **A risky one waited for a reviewer,** and couldn't be downloaded until then.
- **A dangerous one was blocked.**

A new site signs nothing without a person. To have the harmless one signed, we chose `--without-review plain`. We tried to approve it with a command first, and Brigalow refused: a reviewer has to have signed in within the last five minutes. So approve on the website.

## Restored the database, by SOP 15

| What we did | Time |
|---|---|
| Restored the database to a new server, and had the tool check it | 9 minutes |
| Moved the site to it, and started it | 7 minutes |

The site on the copy answered, signed a new harmless script, and treated the other two as before.

## Upgraded from 1.105 to 1.114, by SOP 14

We installed the published 1.105 on an empty database server, used it, and upgraded it with its data. Two changes to the database come between those versions.

| What we looked at | What we found |
|---|---|
| How long it took, with the images built before | 4 minutes |
| The site while it ran, asked every two seconds | It answered all 105 times |
| A script signed on 1.105 | The same file, byte for byte |
| A script that was waiting for a reviewer | Still waiting |
| Somebody who was signed in | Still signed in |
| The list of signed files | The same |
| The audit log | All 29 entries were there, unchanged, with 5 new ones |
| Three new scripts on 1.114 | One signed, one waiting and one blocked |

## What we changed from the guide

- **We left out the vault's purge protection,** so that we could delete it the same day. A real installation has it, and nobody can turn it off.
- The names had "ready" and a date in them.
- The two installations shared a vault, a registry and a network. Each had its own database server and its own private folder.

## What this didn't test

- **A subscription that has never had Brigalow,** or your organisation's own rules for Azure.
- **A real certificate authority.**
- **Going back from 1.114 to 1.105.** That needs a copy of the database from before the upgrade. We did both halves of it, separately: moving to a copy above, and [going back a version](../trial-installation/README.md) in December.
- **A large database, or lots of people at once.**
- **Losing the whole region.**
- **Docker and Helm.** This was only Azure.

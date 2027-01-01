# Azure Deployment Guide 2 - Plan it first

## 2.1 Keep testing and production apart

![Keep testing and production apart](images/azure-environments.png)

*Figure 1. Keep testing and production apart*

Install a test site first, and keep it. You’ll use it to try upgrades and rehearse procedures.

> **Danger:** Never let production computers trust the test certificate. Anyone who can get a file signed on the test site could then run it in production.

## 2.2 Decisions to make before you start

| Decision | Our advice | Who decides |
|----|----|----|
| Region | Australia East, or Australia Southeast. The templates refuse any other | Platform team |
| Who can reach the site | List your office and VPN ranges. Nobody else can connect | Network team |
| Whether it’s on the internet at all | On, but closed to everyone except the ranges you list. If your rules need it off the internet, choose that now, because it can’t be changed later (section 5.3) | Network and security teams |
| Network range | Brigalow’s own network uses `10.60.0.0/16`. If you’ll connect it to a network that already uses that, choose another now with `--network` (section 5.3) | Network team |
| Certificate authority | Your organisation’s own, often Microsoft’s Active Directory Certificate Services. The *Administrator Guide*, guide 4, helps you choose and says what to ask for. Brigalow can’t use every kind, so do the checks in section 9 before you install. A throwaway one is fine for a test site | Security team |
| Name on the certificate | What people will recognise, such as *Example Department Script Signing*. Windows also shows it when someone installs a signed program, so choose one that suits both | Security team |
| Timestamps | On. They keep signatures valid after the certificate expires. The service sees fingerprints only, but may be overseas | Security team |
| How many approvals | 1 to start | System owner |
| How long to keep uploads | Ask your records team. Brigalow keeps everything until you choose a period on its **Retention** page | Records team |
| Which SIEM | Microsoft Sentinel is the simplest on Azure | Security team |
| Email | A shared mailbox for Brigalow to send from | Exchange administrator |
| Threat lists | Any TAXII 2.1 feed you can join | Security team |
| Office macros | Off to start with. Turn them on at your test site and do the test in SOP 19 before you turn them on in production | Security team |
| Programs and installers | Off to start with. First decide who’ll review them, and how they’ll check where a file came from. Plan for App Control too, because Windows doesn’t check a program’s signature without it. SOP 20 has the steps | Security team |

## 2.3 Which signing service

|  | Key Vault HSM key (default) | Azure Artifact Signing (optional) |
|----|----|----|
| Where it signs | Australia | Overseas. Japan East is the closest region |
| What signing sends outside Australia | Nothing, unless you add timestamps | Fingerprints, never files |
| Certificate | From your own authority. You renew it | From Microsoft, replaced about once a day |
| Works with `AllSigned` | Yes | Not practically |
| Works with App Control | Yes | Yes |

Choose the Key Vault key unless you have a particular reason not to.

## 2.4 What drives the cost

Use the [Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/) for current prices.

| Service | Charged for |
|----|----|
| Key Vault Premium | Each HSM key per month, plus a little per signature |
| PostgreSQL | The server, all the time, and its storage and backups |
| Container Apps | CPU and memory, all the time, because one copy always runs |
| Container Instances | Seconds used by each scan. Checking signed files again uses one container a day, and one for every 100 files after you rebuild the sandbox image |
| Container Registry | A daily rate for the size you choose |
| Log Analytics and Sentinel | Each GB collected, and keeping it past the included period |
| Private endpoint | Each hour it exists, plus a little for the data through it |

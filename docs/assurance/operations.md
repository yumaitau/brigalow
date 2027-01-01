# Installing, upgrading, removing and recovering

The steps are in the guides. This page says what we've tried, how long it took, and what hasn't been tried.

## Install, upgrade, go back, remove

| | On Azure | With Docker or Helm |
| --- | --- | --- |
| **Install** | [Azure setup](../guides/azure-setup.md). 28 minutes, [on 29 December 2026](../proof/trial-installation/README.md) and [again on 1 January 2027](../proof/clean-install/README.md), from the guide alone. Not tried in a brand-new subscription, or with an organisation's own certificate authority | [Production reference](../../deploy/production/README.md). Tried with a software HSM on one computer. Not tried on a real cluster, or with an HSM from a maker |
| **Install without internet** | No. It needs Azure's own services | [A folder you pack and carry across](../guides/offline.md). Tried with Docker on one computer, cut off from the internet, with a software HSM. Not tried on a real cluster or with a real HSM |
| **Upgrade** | SOP 14. 3 to 4 minutes, and the site answered throughout. [From 1.105 to 1.114](../proof/clean-install/README.md), with two changes to the database, everything was still there | [Operations](../operations.md#upgrade) |
| **Go back** | SOP 14. 6 minutes. If the newer version changed the database, you go back to a copy of it and **lose what happened since** | The same, by hand |
| **Remove** | Azure guide, "Remove Brigalow". We removed the trial that way | Delete the containers or the release, the database, its backups, and the keys in your HSM. There are no written steps |

**What removal leaves behind on Azure:** the vault can be recovered for 90 days, and nobody can delete it sooner. If you turned on email, take away Brigalow's permission in Exchange too. Signed files go on working, so change your computers first if you're stopping for good.

**What to export first:** the audit log (**Download as evidence**), the list of signed files, and the list of people (ism-2053).

## When something fails

Brigalow runs as **one copy**. There's no second server that takes over.

| What fails | What stops | Back after | Lost |
| --- | --- | --- | --- |
| The server | The site. Signed files go on working | Azure restarts it by itself. We haven't measured a crash. Checks that were running start again after about two minutes | Nothing that was saved |
| Access to the vault | Signing. People can still read, and stop files | 28 seconds after the connection was back, in our test | Nothing. Approved files wait for up to 24 hours |
| The database | The site | Azure restarts it. We haven't measured that | Nothing that was saved |
| The database is damaged or deleted | The site | **7 to 9 minutes to restore and check, and 5 and a half to 7 to move the site to the copy,** in our tests | What happened after the moment you restore to |
| The signing key is lost for good | Signing | As long as your certificate authority takes for a new certificate | Nothing. Files signed before go on working, if they have a timestamp |
| The whole Azure region | The site | A new, empty site with a new key (SOP 15). **Not tried** | **Everything, unless you chose backups in a second region when the database was made.** The template doesn't |

These are times from a small test site. A large database takes longer to restore. Choose your own targets, and measure them when you practise (SOP 15).

# Azure Deployment Guide 4 - Before you start

You need:

- **Owner** on an Azure subscription. The templates assign roles, which Contributor can’t do
- permission in Microsoft Entra ID to create an app registration and groups
- a certificate authority that can issue a code-signing certificate, or you can use a throwaway one for a test site. **Get its root certificate now,** because section 6.1 needs it. If you don’t know who that is, start with the *Administrator Guide*, guide 4
- a computer with the Azure CLI, Python 3.10 or later, OpenSSL, Git and `curl`
- a copy of the repository. [Install the Entire command](https://docs.entire.com/installation), sign in with `entire login`, then run `entire repo clone et/jusso-dev/brigalow`

![Deployment, start to finish](images/deploy-stages.png)

*Figure 1. Deployment, start to finish*

**Copy the commands from `docs/guides/azure-setup.md` in the repository, not from this document.** Long commands here can be split across lines. The file covers sections 5, 6, 8, 9, 12 and 13. Sections 10.4 to 10.6 are in `email.md` and `threat-lists.md` beside it. The commands in section 11 are only here.

Replace anything in angle brackets, such as `<subscription ID>`, along with the example names, *Example Department*, and the example network, `203.0.113.10/32`.

Run every command from the top folder of the repository, in one terminal window. They’re written for macOS or Linux. On Windows, use Windows Subsystem for Linux. Azure Cloud Shell can’t finish the job, because its address keeps changing and Brigalow only answers the networks you list. The Python that comes with macOS is too old, so install a newer one.

> **Note:** If your organisation separates these duties, sections 5, 6.1 and 8 need the platform team, sections 6.2 and 7 need the identity team, and section 9 needs a key custodian and your certificate authority.

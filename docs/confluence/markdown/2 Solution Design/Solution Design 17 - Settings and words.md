# Solution Design 17 - Settings and words

## 17.1 Main settings

| Setting | What it does |
|----|----|
| `mode` | `production` or `lab`. Production refuses software keys |
| `backend` | Where keys live: `azure_key_vault`, `pkcs11` or `software` |
| `[key_vault]` | The vault’s address, and which keys belong to which project |
| `[intake.scanner]` | How sandboxes are started |
| `[[intake.bindings]]` | Which policies the portal uses, with another one for Office files (`macro_policy`) or programs (`program_policy`) if you like, and whether it accepts Office files (`macros`), and programs and installers (`programs`) |
| `group_projects` | In the identity file, beside `group_roles`: which group gives which role in which project. Empty unless you set it |
| `[tsa]` | The timestamp service and its certificate. For two to four services, asked in order, `[[tsa]]` for each |
| `[[trust_anchors]]` | Root certificates that signing certificates must lead to |
| `[[siem]]` | Where to send the audit log |
| `[[email]]` | The mailbox to send from, the time zone and when to remind people |
| `[[threat_feeds]]` | Each threat list, and what to do about a match |
| `[[notifications]]` | Another system to tell when something happens |
| `[rate_limit]` | Requests allowed for each person or token. The default is 600 a minute |
| `[support]`, `logo_file` | Your help desk and logo |

Passwords never go in the settings file. They come from the environment, or from files only Brigalow can read.

## 17.2 Words

| Word | Meaning |
|----|----|
| **Authenticode** | Microsoft’s standard for signing programs and scripts |
| **CMS, PKCS \#7** | The standard container for a signature and its certificates |
| **HSM** | Hardware security module. It uses keys without giving them out |
| **Macro, VBA** | A small program inside an Office file, and the language it’s written in |
| **Managed identity** | An Azure service’s own login, with no password |
| **OpenID Connect** | The standard way to sign in through another service |
| **PE, MSI** | The file formats of Windows programs and libraries, and of Windows installers |
| **PKCE** | A protection against someone intercepting a sign-in |
| **PKCS#11** | The standard way for programs to talk to an HSM |
| **RFC 3161** | The standard for timestamps |
| **SIEM** | A security team’s system for watching logs |
| **TAXII, STIX** | The standard ways to share threat lists, and to describe what’s in them |
| **V3 signature** | Microsoft’s newest kind of signature for macros |

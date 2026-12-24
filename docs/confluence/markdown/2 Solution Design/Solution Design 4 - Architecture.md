# Solution Design 4 - Architecture

![Inside Brigalow](images/components.png)

*Figure 1. Inside Brigalow*

| Part | What it does |
|----|----|
| **brigalow-server** | The website and API. Handles sign-in, uploads, scanning, signing, email, threat lists and SIEM feeds |
| **brigalow-core** | The rules: verdicts, risks in macros and programs, approvals, roles, policies and the audit chain. It has no network or disk access, which makes it easier to test and review |
| **brigalow-store** | All database access. Every query is limited to one organisation |
| **brigalow-crypto** | Talks to HSMs, builds and checks signatures, certificates and timestamps. Reads and signs scripts, Office files, programs and installers |
| **brig** | Command-line tool for signing files and checking audit logs |
| **brigalow-pkcs11** | Lets existing signing tools use Brigalow |
| **Operator tools** | `brigalow-admin` for the database, `brigalow-audit` for signed checkpoints, `brigalow-ca` for an optional private certificate authority |
| **Sandbox** | A separate image with PowerShell 7, ClamAV and the code rules. It knows nothing about Brigalow |

## 4.1 Technology

| Choice | Why |
|----|----|
| Rust | Memory safety in a program that handles hostile input |
| Pages made on the server, with htmx | No JavaScript build system and very little code in the browser |
| PostgreSQL | Transactions, so an action and its audit entry are saved together. Row-level security keeps organisations apart |
| Published cryptography libraries (RustCrypto) | Reviewed by others. Nothing home-made |
| Azure Key Vault Premium | HSM keys in Australia, without running hardware |
| Azure Container Instances | A new, isolated container for each upload |

# Solution Design 8 - What it connects to

| Connects to | Why | How it signs in | What’s sent | If it’s down |
|----|----|----|----|----|
| Microsoft Entra ID | Sign-in | OpenID Connect with PKCE | Nothing about uploads | Nobody new can sign in |
| Azure Key Vault | Signing, and its own passwords | Managed identity, over a private connection | A fingerprint | Nothing can be signed, and approved files wait for up to 24 hours. The site stays open, but can’t start |
| Azure Container Instances | Sandboxes | Managed identity | The uploaded file, inside your network | Uploads can’t be checked |
| Azure Monitor, through a data collection endpoint and rule | Sentinel | Managed identity | Audit entries | Brigalow keeps its place and catches up |
| Splunk, HTTPS, syslog | Other SIEMs | A token, or TLS | Audit entries | The same |
| Microsoft Graph (optional) | Email | Managed identity. For a mailbox in another tenant, an app that trusts it | Names, file names, reasons and links | Emails wait, and are sent later if they still matter |
| TAXII 2.1 feeds (optional) | Threat lists | A password or token, kept in Key Vault | Nothing about uploads | The last copy is used, and each file’s page says so |
| Timestamp services, up to four | Proof of when | None | A fingerprint of the signature | The next one is asked. If none answers, files that need one can’t be signed |
| Azure Artifact Signing (optional) | Another way to sign | Managed identity | A fingerprint | Requests that use it fail |
| Your own checks, called gates (optional) | Extra rules before signing | A shared secret | IDs, the requester’s verified details and the fingerprint | The request is refused |

## 8.1 The API

| Request | Does |
|----|----|
| `POST /v1/orgs/{org}/projects/{project}/scripts` | Uploads a file. For a program or installer, `origin` says where it came from, and is required |
| `GET /v1/orgs/{org}/scripts/{id}` | Gets its status. `waiting_for` says which service or key an approved file is waiting for, and is empty otherwise. `has_attestation` says whether there’s a signed build record to download. For an Office file, `macros` says what its code can do, in the same lines as its page: `may_be_incomplete`, `can`, `cannot_tell`, `not_recognised`, `not_recognised_means` and `cannot_see`. Something under `not_recognised` can still be in the code. It’s empty for other files, until the checks finish, and once the file is deleted. It isn’t a verdict, so don’t let a build decide by it |
| `GET /v1/orgs/{org}/scripts/{id}/signed` | Downloads the signed copy |
| `GET /v1/orgs/{org}/scripts/{id}/attestation` | Downloads the signed build record, for a file from a build under a policy with a key for build records. 404 if it has none, 409 if it can’t be downloaded now, and 410 once the file is deleted |
| `POST /v1/orgs/{org}/projects/{project}/policies` | Creates a policy, and answers 201. If the site asks for a second person, it answers 202: the policy waits, and can’t be used or found until somebody confirms it on the **Policies** page. `people_and_tokens` lets people and API tokens use a policy for uploads that has a key for build records, without a record. It’s off if it’s left out |
| `POST /v1/orgs/{org}/projects/{project}/keys` | Registers a key |
| `POST /v1/orgs/{org}/keys/{key}/csr`, `/certificate`, `/activate`, `/disable`, `/retire` | Moves a key through its life. `/activate` takes `seen`, the SHA-256 of the certificate you’ve looked at. Without it, you must have loaded that certificate yourself. If the site asks for a second person, that’s the one person who can’t, so send `seen` |
| `POST /v1/orgs/{org}/tokens` | Creates an API token |
| `GET /healthz`, `GET /livez` | Shows whether it’s healthy, or running |

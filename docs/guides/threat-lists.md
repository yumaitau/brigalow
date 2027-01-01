# Check scripts against threat lists

Brigalow can compare every upload with threat feeds: lists of harmful files, and of the domains, addresses and links attackers use. It works with any feed that supports TAXII 2.1, the standard way to share them.

## What it does

| It looks for | If it's listed |
| --- | --- |
| The file, by its SHA-256, SHA-1 or MD5 fingerprint | Blocked |
| A domain, IP address or link in the file, or an address a script tried to reach in the sandbox | Blocked, or sent to a reviewer if you choose that |
| A name under a listed domain, such as `cdn.bad.example` when `bad.example` is listed | Sent to a reviewer |

It sees through simple hiding: an address split into pieces, written as `bad[.]example`, or encoded in Base64. The finding names the feed, the address and where it is.

**What it reads depends on the file.** In a script, it reads everything. In an Office file, it reads the macros. In a program or installer, it reads only full web addresses, such as `https://bad.example/file`, so it misses a domain or IP address on its own. It doesn't look inside the files an installer carries.

**It keeps checking after signing.** When a feed adds a file you've signed, or an address that one mentions, Brigalow stops anyone downloading it, shows it at the top of the **Threat lists** page, adds `threat.found_later` to the audit log, and emails administrators, the file's owner, and whoever uploaded or downloaded it. Copies already on computers still run, so your security team has to deal with those. If a reviewer approved a file even though it matched a list, the entries they were shown don't stop it later, but any other one does.

## What a file's page says

Once a file has been checked, its page says one of three things:

| It says | When |
| --- | --- |
| **No known indicators of compromise found** | The malware scan was clean, and neither the file nor any address in it is on a list |
| **Indicators of compromise found** | Something matched. The page says what, and on which list |
| **No malware found, but addresses weren't compared** | The malware scan was clean, but no list of files and addresses was available |

Underneath, it lists the addresses the file mentions and where they are, what a script tried to reach in the sandbox, and each list with its size and last update. The same details are in the API's answer, under `compared`.

## Explain findings with MITRE ATT&CK

[MITRE ATT&CK](https://attack.mitre.org/) is a public list of the techniques attackers use. It has no files or addresses, so it can't show whether a file is harmful. Brigalow uses it to explain findings instead: a reviewer sees "T1059.001 PowerShell" under a finding, with a link to read more, and your SIEM gets the numbers in `Details.techniques`. It never changes a result.

It's free and needs no account. Follow the steps below with this entry:

```json
{
  "name": "MITRE ATT&CK",
  "kind": "techniques",
  "url": "https://attack-taxii.mitre.org/api/v21/collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/",
  "every_minutes": 1440
}
```

Connect a feed with real indicators as well. With only ATT&CK connected, pages say that addresses weren't compared.

## Set it up in Azure

1. Ask the feed's owner for the address of one collection, which ends in `/collections/<id>/`, and a username and password or a token.
2. In a [working session](azure-setup.md#open-a-working-session), put the password or token in Key Vault. The command asks you to type it, so it isn't saved in your command history:

   ```bash
   deploy --stage feed-password --feed "Example CERT"
   ```

3. Create `$W/threat-feeds.json`. Add more entries to the list for more feeds:

   ```json
   [
     {
       "name": "Example CERT",
       "url": "https://taxii.example/api/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/",
       "username": "agency",
       "password": "key-vault"
     }
   ]
   ```

   Write `key-vault` exactly as shown. It says where the password is, and the file must never hold the password itself. The name has to match step 2. For a token, leave out `username`. For an open feed, leave out both.
4. Add `--threat-feeds "$W/threat-feeds.json"` to `$W/app-command`, then run it.
5. In Brigalow, open **Threat lists**. A feed shows when it was last updated once it has loaded. A large one can take a few minutes the first time.

**To change the password later,** run step 2 again. Brigalow reads it from Key Vault each time it updates the list, so there's nothing to restart.

## Settings

If you don't use our Azure tool, add this to Brigalow's configuration:

```toml
[[threat_feeds]]
org = "<organisation UUID>"
name = "Example CERT"
kind = "indicators"                                  # or "techniques", for MITRE ATT&CK
url = "https://taxii.example/api/collections/<id>/"
username = "agency"                                  # leave out to use the secret as a token
secret_file = "/run/brigalow/feed-password"          # mode 0600
tls_ca_file = "/run/brigalow/feed-ca.pem"            # only if your own CA issued its certificate
every_minutes = 60                                   # 5 to 10080
on_match = "block"                                   # or "review"; a listed file is always blocked
min_confidence = 0                                   # skip entries the feed is less sure of, 0 to 100
ignore = ["github.com"]                              # domains and addresses that never count
```

To keep the password in Azure Key Vault instead, replace `secret_file` with these. The managed identity needs the **Key Vault Secrets User** role on that one secret:

```toml
secret_url = "https://<vault>.vault.azure.net/secrets/<name>"
client_id = "<client ID of Brigalow's managed identity>"
```

The Azure tool accepts the same names in the JSON file, except `org` and `tls_ca_file`, with `"password": "key-vault"` instead of `secret_file`. On Azure, threat feeds must use a publicly trusted HTTPS certificate.

## If a feed is wrong

Feeds sometimes list something everyone uses. **If the feed takes the entry out again,** new files are fine, and an administrator can let people use the signed ones again on the **Threat lists** page, with a reason. Until then they stay blocked.

**If the feed still has it,** nobody can override that on the site, so add the domain or address to `ignore` and run the app command. That covers names under it too. Then upload the file again. A signed file that was stopped can be downloaded again, unless it matches something else that's listed. Then it stays blocked, and administrators get an email about that instead.

If a feed is often wrong, set `on_match` to `review`, or raise `min_confidence`.

## What it doesn't do

- It uses entries that name one thing. An entry such as "this address **and** that port" needs both to be true, so Brigalow ignores it instead of guessing.
- It ignores private addresses, and ranges so wide they'd match much of the internet.
- A determined attacker can hide an address better than this can find it. The other checks still apply.
- If a feed can't be updated, Brigalow keeps using its last copy, and each file's page says so. If a feed has never loaded, files can still be signed, and their pages say the list wasn't used.
- It knows a file by the original someone uploaded. A feed that lists the signed copy's fingerprint won't match.
- It sends nothing about your files to the feed's owner. It downloads the list and compares it here.
- Client certificates aren't supported, only passwords and tokens.

We tested this against a stand-in TAXII server, including wrong passwords, outages, redirects, several pages and withdrawn entries. ATT&CK is connected to MITRE's real server. We haven't connected a real feed of files and addresses yet.

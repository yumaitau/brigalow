# Check scripts against threat lists

Brigalow can compare every script with threat feeds: lists of harmful files, and of the domains, addresses and links attackers use. It works with any feed that supports TAXII 2.1, the standard way to share them.

## What it does

| It looks for | If it's listed |
| --- | --- |
| The file, by its SHA-256, SHA-1 or MD5 fingerprint | Blocked |
| A domain, IP address or link in the script, or an address it tried to reach in the sandbox | Blocked, or sent to a reviewer if you choose that |
| A name under a listed domain, such as `cdn.bad.example` when `bad.example` is listed | Sent to a reviewer |

It sees through simple hiding: an address split into pieces, written as `bad[.]example`, or encoded in Base64. The finding names the feed, the address and the line.

**It keeps checking after signing.** When a feed adds something that a signed script mentions, Brigalow stops anyone downloading that script, shows it at the top of the **Threat lists** page, adds `threat.found_later` to the audit log, and emails administrators. Copies already on computers still run, so your security team has to deal with those.

## Set it up in Azure

1. Ask the feed's owner for the address of one collection, which ends in `/collections/<id>/`, and a username and password or a token.
2. In a [working session](azure-setup.md#open-a-working-session), save the password in the private folder:

   ```bash
   printf '%s' '<password or token>' > "$W/feed-password"
   ```

3. Create `$W/threat-feeds.json`. Add more entries to the list for more feeds:

   ```json
   [
     {
       "name": "Example CERT",
       "url": "https://taxii.example/api/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/",
       "username": "agency",
       "password_file": "feed-password"
     }
   ]
   ```

   For a token, leave out `username`.
4. Add `--threat-feeds "$W/threat-feeds.json"` to `$W/app-command`, then run it.
5. In Brigalow, open **Threat lists**. A feed says **Up to date** once it has loaded. A large one can take a few minutes the first time.

## Settings

If you don't use our Azure tool, add this to Brigalow's configuration:

```toml
[[threat_feeds]]
org = "<organisation UUID>"
name = "Example CERT"
url = "https://taxii.example/api/collections/<id>/"
username = "agency"                                  # leave out to use the secret as a token
secret_file = "/run/brigalow/feed-password"          # mode 0600; or secret_env = "NAME"
tls_ca_file = "/run/brigalow/feed-ca.pem"            # only if your own CA issued its certificate
every_minutes = 60                                   # 5 to 10080
on_match = "block"                                   # or "review"; a listed file is always blocked
min_confidence = 0                                   # skip entries the feed is less sure of, 0 to 100
ignore = ["github.com"]                              # domains and addresses that never count
```

The Azure tool accepts the same names in the JSON file, with `password_file` instead of `secret_file`.

## If a feed is wrong

Feeds sometimes list something everyone uses. Nobody can override a block, so add the domain or address to `ignore` and run the app command. That covers names under it too. Then upload the script again. A signed script that was stopped can be downloaded again.

If a feed is often wrong, set `on_match` to `review`, or raise `min_confidence`.

## What it doesn't do

- It uses entries that name one thing. An entry such as "this address **and** that port" needs both to be true, so Brigalow counts it under **Entries not used** instead of guessing.
- It ignores private addresses, and ranges so wide they'd match much of the internet.
- A determined attacker can hide an address better than this can find it. The other checks still apply.
- If a feed can't be updated, Brigalow keeps using its last copy, and each script's page says so. If a feed has never loaded, scripts are still signed, and their pages say the list wasn't used.
- It sends nothing about your scripts to the feed's owner. It downloads the list and compares it here.
- Client certificates aren't supported, only passwords and tokens.

We tested this against a stand-in TAXII server, including wrong passwords, outages, redirects, several pages and withdrawn entries. We haven't connected it to a real feed yet.

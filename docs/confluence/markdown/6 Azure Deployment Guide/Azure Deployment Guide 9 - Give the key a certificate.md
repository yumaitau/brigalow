# Azure Deployment Guide 9 - Give the key a certificate

Get a signing certificate explains what this is, where to get it and what to ask for.

**You can do most of this in the browser instead.** Sign in as a custodian, open **Keys** and follow **Set up signing**. When it asks for the key’s ID, enter what `echo "$KEY"` shows. Check your authority first, as below. Whichever you choose, run the next block, because section 9 needs it.

Sign in as a custodian here too. This makes two files, `session.txt` and `session.json`, that work like a password for up to an hour. If you don’t use them for 15 minutes they stop, and you run this block again.

``` bash
az account get-access-token --subscription "$S" --scope "api://$APP/cli" --query accessToken -o tsv \
  | sed 's/^/header = "Authorization: Bearer /; s/$/"/' \
  | curl --fail --silent --show-error --config - --request POST --cookie-jar "$W/session.txt" "$B/auth/$ORG/entra/cli" > "$W/session.json"

python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["roles"])' "$W/session.json"

api() {
  curl --fail-with-body --silent --cookie "$W/session.txt" --header "Origin: $B" --header 'Content-Type: application/json' \
    --header "x-csrf-token: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["csrf"])' "$W/session.json")" "$@"
}
```

**It should print `key_custodian` and `org_admin`.** If `curl` says `403`, or a role is missing, stop here. You aren’t in that group, its ID in `entra.json` is wrong, or your Azure CLI token is older than the change. The first row of If something goes wrong has the steps.

Register the key and ask for a certificate request:

``` bash
api "$B/v1/orgs/$ORG/projects/$PROJECT/keys" \
  --data "{\"remote_key\":\"$KEY\",\"algorithm\":\"rsa3072\",\"purpose\":\"intake\",\"offline\":false}"
api "$B/v1/orgs/$ORG/keys/$KEY/csr" --data '{"subject":"CN=Example Department Script Signing,O=Example Department"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["csr"])' > "$W/code-signing-request.csr"
```

**Keep a copy of `$W` where your Azure operators keep such things now**, before you wait for the certificate. Leave out `session.txt` and `session.json`, and `root.key` if it’s there.

Send `code-signing-request.csr`, in your private folder, to your certificate authority. Ask for a **code signing** certificate, with the words in What to ask for. The name you put in the subject is what people see as the publisher.

**Check your authority can be used, ideally before you order.** Brigalow can’t check everything a certificate can say, and refuses a chain it can’t check. Some government authorities say things it can’t. Save each of your authority’s issuing certificates in your private folder, `$W`, as `issuing-ca.der`, and its root as `root.pem`. Later, save your new certificate there as `script-signing.der`. Keep them out of the repository folder, so that checking your copy still works. Run these on each one:

``` bash
for f in "$W/issuing-ca.der" "$W/root.pem" "$W/script-signing.der"; do
  [ -f "$f" ] || continue
  echo "== $f"
  openssl x509 -in "$f" -noout -text | grep -E 'critical|secp521r1'
  openssl x509 -in "$f" -noout -text | grep -A6 'Name Constraints' | grep DirName
done
```

Brigalow can use your authority if:

- every line with **critical** names one of **Key Usage**, **Basic Constraints**, **Name Constraints**, **Subject Alternative Name**, **Extended Key Usage** or **CRL Distribution Points**. The root is the exception: it can mark what it likes
- there’s no **secp521r1** anywhere
- there’s no **DirName** line. That means the authority limits which names it can issue, in a way Brigalow can’t check

If not, Brigalow can’t use that authority today. Stop here and ask whoever runs it.

**Using the throwaway authority from section 6.1?** Sign the request yourself, and leave `issuing-ca.der` out of the command that follows:

``` bash
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > "$W/leaf.ext"
openssl x509 -req -in "$W/code-signing-request.csr" -CA "$W/root.pem" -CAkey "$W/root.key" -days 365 \
  -extfile "$W/leaf.ext" -outform DER -out "$W/script-signing.der"
```

When it comes back, save it and any issuing certificates in DER format, and load them with the signing certificate first:

``` bash
python3 -c 'import json,sys; print(json.dumps({"chain": [list(open(f,"rb").read()) for f in sys.argv[1:]]}))' \
  "$W/script-signing.der" "$W/issuing-ca.der" > "$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/certificate" --data "@$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/activate" --data '{}'
```

The last reply should include `"state":"active"`. If somebody else loaded the certificate, it says so instead, and nothing is activated. Look at the certificate on the key’s page, and activate the key there.

Then add the two signing policies.

You need two policies: one for scripts that pass every check, and one for files a person must decide on. In the second, `role:approver` means anyone with the Approver role can decide, except on their own uploads.

``` bash
python3 - "$KEY" > "$W/policies.txt" <<'PY'
import json, sys
rule = {"approvers": ["role:approver"], "required": 1, "ttl_seconds": 604800}
for name, approval in (("scripts-auto", None), ("scripts-review", rule)):
    print(json.dumps({"name": name, "key": sys.argv[1], "purpose": "intake", "claims": {}, "algorithms": ["rsa3072"],
                      "timestamp": "disabled", "approval": approval}))
PY
while IFS= read -r policy; do
  api "$B/v1/orgs/$ORG/projects/$PROJECT/policies" --data "$policy"; echo
done < "$W/policies.txt"
```

To need two approvals, set `required` to 2. Policies can’t be edited: create new ones with new names, then add `--policies new-auto,new-review` to `$W/app-command` and run it.

**To need two only for programs or Office files,** leave these as they are, create one more policy with `required` set to 2, and add `--program-policy` or `--macro-policy` with its name.

Without timestamps, signatures stop working when the certificate expires. Add a timestamp service, then use `"timestamp": "required"`. Name a second one as well, so that signing goes on when the first is away.

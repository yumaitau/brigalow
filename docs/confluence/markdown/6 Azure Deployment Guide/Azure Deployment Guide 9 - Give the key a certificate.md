# Azure Deployment Guide 9 - Give the key a certificate

Sign in as a custodian. This makes two files, `session.txt` and `session.json`, that work like a password for up to an hour.

``` bash
az account get-access-token --subscription "$S" --scope "api://$APP/cli" --query accessToken -o tsv \
  | sed 's/^/header = "Authorization: Bearer /; s/$/"/' \
  | curl --fail --silent --config - --request POST --cookie-jar "$W/session.txt" "$B/auth/$ORG/entra/cli" > "$W/session.json"

api() {
  curl --fail-with-body --silent --cookie "$W/session.txt" --header "Origin: $B" --header 'Content-Type: application/json' \
    --header "x-csrf-token: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["csrf"])' "$W/session.json")" "$@"
}
```

Register the key and ask for a certificate request:

``` bash
api "$B/v1/orgs/$ORG/projects/$PROJECT/keys" \
  --data "{\"remote_key\":\"$KEY\",\"algorithm\":\"rsa3072\",\"purpose\":\"intake\",\"offline\":false}"
api "$B/v1/orgs/$ORG/keys/$KEY/csr" --data '{"subject":"CN=Example Department Script Signing,O=Example Department"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["csr"])' > script-signing.csr
```

**Keep a copy of `$W` where your Azure operators keep such things now**, before you wait for the certificate. Leave out `session.txt` and `session.json`, and `root.key` if it’s there.

Send `script-signing.csr` to your certificate authority. Ask for a **code signing** certificate. The name you put in the subject is what people see as the publisher.

**Using the throwaway authority from section 6.1?** Sign the request yourself, and leave `issuing-ca.der` out of the command that follows:

``` bash
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > "$W/leaf.ext"
openssl x509 -req -in script-signing.csr -CA "$W/root.pem" -CAkey "$W/root.key" -days 365 \
  -extfile "$W/leaf.ext" -outform DER -out script-signing.der
```

When it comes back, save it and any issuing certificates in DER format, and load them with the signing certificate first:

``` bash
python3 -c 'import json,sys; print(json.dumps({"chain": [list(open(f,"rb").read()) for f in sys.argv[1:]]}))' \
  script-signing.der issuing-ca.der > "$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/certificate" --data "@$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/activate" --data '{}'
```

The last reply should include `"state":"active"`.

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

Without timestamps, signatures stop working when the certificate expires. Add a timestamp service, then use `"timestamp": "required"`.

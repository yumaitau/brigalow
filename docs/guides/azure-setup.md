# Set up Brigalow in Azure

This guide takes you from an empty Azure subscription to a working script portal. Allow about an hour, plus however long your certificate authority takes to issue one certificate.

Everything runs in Australia East or Australia Southeast. Read [what gets created](../../deploy/azure/README.md) first.

## Before you start

You need:

- **Owner** on an Azure subscription
- permission in Microsoft Entra ID to create an app registration and groups
- a certificate authority that can issue a code-signing certificate. For a trial, Brigalow can make a throwaway one
- the Azure CLI, Python 3, OpenSSL and a copy of this repository

Run every command from the top folder of the repository, in one terminal window.

## 1. Choose names and make a private folder

```bash
az login
S=<subscription ID>
G=rg-brigalow
umask 077
W=$(mktemp -d)
echo "$W"
```

`$W` holds passwords while you work. Keep it until step 9.

## 2. Create the Azure resources

```bash
openssl rand -hex 24 > "$W/owner_password"
openssl rand -hex 24 > "$W/app_password"
az group create --subscription "$S" -n "$G" -l australiaeast

python3 - "$W" "$(az ad signed-in-user show --query id -o tsv)" <<'PY'
import json, pathlib, sys
w = pathlib.Path(sys.argv[1])
values = {"operatorObjectId": sys.argv[2], "databasePassword": (w / "owner_password").read_text().strip()}
(w / "params.json").write_text(json.dumps({
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
    "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in values.items()}}))
PY

az deployment group create --subscription "$S" -g "$G" -n brigalow \
  -f deploy/azure/main.bicep -p "@$W/params.json" --query properties.provisioningState
rm "$W/params.json"
```

This takes 10 to 15 minutes. It should end with `"Succeeded"`.

## 3. Build the images

```bash
output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
R=$(output registryName)

az acr build   --subscription "$S" -r "$R" -t brigalow:1 --platform linux/amd64 --target production .
az acr build   --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
az acr import  --subscription "$S" -n "$R" --source docker.io/library/postgres:16-alpine -t postgres:16-alpine
```

## 4. Prepare the keys and the sandbox

Copy your certificate authority's root certificate, in PEM format, to `$W/root.pem`. If you skip this, the next command creates a throwaway test authority instead.

```bash
deploy() { python3 deploy/azure/deploy.py --subscription "$S" --group "$G" --work "$W" --entra "$W/entra.json" "$@"; }
deploy --stage prepare

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/state.json" "$1"; }
ORG=$(field org); PROJECT=$(field project); KEY=$(field script_key)
B="https://brigalow.$(output domain)"
echo "$B"
```

The signing keys are made inside the HSM and can't be copied out. `$B` is your site's address.

## 5. Connect Microsoft Entra ID

Create the app registration. The address must match exactly.

```bash
APP=$(az ad app create --display-name Brigalow --sign-in-audience AzureADMyOrg \
  --public-client-redirect-uris "$B/auth/$ORG/entra/callback" --query appId -o tsv)
az ad app update --id "$APP" --set groupMembershipClaims=SecurityGroup
az ad sp create --id "$APP" --query id -o tsv
```

Administrators finish the setup with the Azure CLI, so let it request tokens for this app:

```bash
python3 - "$W" "$APP" <<'PY'
import json, pathlib, sys, uuid
w, app = pathlib.Path(sys.argv[1]), sys.argv[2]
text = "Sign in to Brigalow from the Azure CLI"
scope = {"id": str(uuid.uuid4()), "value": "cli", "type": "User", "isEnabled": True, "adminConsentDisplayName": text,
         "adminConsentDescription": text, "userConsentDisplayName": text, "userConsentDescription": text}
api = {"requestedAccessTokenVersion": 2, "oauth2PermissionScopes": [scope]}
(w / "scope.json").write_text(json.dumps({"identifierUris": [f"api://{app}"], "api": api}))
allowed = [{"appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46", "delegatedPermissionIds": [scope["id"]]}]
(w / "allow.json").write_text(json.dumps({"api": {**api, "preAuthorizedApplications": allowed}}))
PY
for f in scope allow; do
  az rest --method patch --url "https://graph.microsoft.com/v1.0/applications(appId='$APP')" --body "@$W/$f.json"
done
```

Create one group for each role:

| Group | People in it can |
| --- | --- |
| `brigalow-submitters` | Upload scripts and download their own signed copies |
| `brigalow-approvers` | Read every upload, and approve other people's |
| `brigalow-admins` | Create projects and policies |
| `brigalow-custodians` | Register signing keys. They can't upload or approve |

```bash
for role in admins custodians submitters approvers; do
  az ad group create --display-name "brigalow-$role" --mail-nickname "brigalow-$role" --query id -o tsv > "$W/$role"
done
python3 - "$W" "$APP" <<'PY'
import json, pathlib, sys
w = pathlib.Path(sys.argv[1])
roles = {r: (w / r).read_text().strip() for r in ("admins", "custodians", "submitters", "approvers")}
(w / "entra.json").write_text(json.dumps({"client_id": sys.argv[2], "cli_scope": "cli", **roles}))
PY
ME=$(az ad signed-in-user show --query id -o tsv)
az ad group member add -g brigalow-admins --member-id "$ME"
az ad group member add -g brigalow-custodians --member-id "$ME"
```

## 6. Start Brigalow

List every network range that may reach the site. Nobody else can connect.

```bash
deploy --stage database --organisation "Example Department"
deploy --stage app --allow 203.0.113.10/32
curl "$B/healthz"
```

You should see `"status":"ok"`.

## 7. Give the script key a certificate

Sign in as a custodian. These two files work like a password for up to an hour.

```bash
az account get-access-token --subscription "$S" --scope "api://$APP/cli" --query accessToken -o tsv \
  | sed 's/^/header = "Authorization: Bearer /; s/$/"/' \
  | curl --fail --silent --config - --request POST --cookie-jar "$W/session.txt" "$B/auth/$ORG/entra/cli" > "$W/session.json"

api() {
  curl --fail-with-body --silent --cookie "$W/session.txt" --header "Origin: $B" --header 'Content-Type: application/json' \
    --header "x-csrf-token: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["csrf"])' "$W/session.json")" "$@"
}
```

Register the key and ask for a certificate request:

```bash
api "$B/v1/orgs/$ORG/projects/$PROJECT/keys" \
  --data "{\"remote_key\":\"$KEY\",\"algorithm\":\"rsa3072\",\"purpose\":\"intake\",\"offline\":false}"
api "$B/v1/orgs/$ORG/keys/$KEY/csr" --data '{"subject":"CN=Example Department Script Signing,O=Example Department"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["csr"])' > script-signing.csr
```

Send `script-signing.csr` to your certificate authority. Ask for a **code signing** certificate. The name you put in the subject is what people see as the publisher.

When it comes back, save it and any issuing certificates in DER format, and load them with the signing certificate first:

```bash
python3 -c 'import json,sys; print(json.dumps({"chain": [list(open(f,"rb").read()) for f in sys.argv[1:]]}))' \
  script-signing.der issuing-ca.der > "$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/certificate" --data "@$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/activate" --data '{}'
```

The last reply should include `"state":"active"`.

## 8. Say who approves what

You need two policies: one for scripts that pass every check, and one for scripts a person must read. Each approver is written as the sign-in service and the person's object ID.

```bash
python3 - "$KEY" "$(az account show --subscription "$S" --query tenantId -o tsv)" <approver object ID> <another> > "$W/policies.txt" <<'PY'
import json, sys
key, tenant, people = sys.argv[1], sys.argv[2], sys.argv[3:]
who = [json.dumps([f"https://login.microsoftonline.com/{tenant}/v2.0", p], separators=(",", ":")) for p in people]
rule = {"approvers": who, "required": 1, "ttl_seconds": 604800}
for name, approval in (("scripts-auto", None), ("scripts-review", rule)):
    print(json.dumps({"name": name, "key": key, "purpose": "intake", "claims": {}, "algorithms": ["rsa3072"],
                      "timestamp": "disabled", "approval": approval}))
PY
while IFS= read -r policy; do
  api "$B/v1/orgs/$ORG/projects/$PROJECT/policies" --data "$policy"; echo
done < "$W/policies.txt"
```

Policies can't be edited. To change the approvers later, create policies with new names and deploy again with `--policies new-auto,new-review`.

Without timestamps, signatures stop working when the certificate expires. [Add a timestamp service](../../deploy/azure/README.md#add-timestamps), then use `"timestamp": "required"`.

## 9. Finish

1. Remove yourself from `brigalow-custodians`. Custodians can't upload or approve.
2. Add your developers to `brigalow-submitters` and your reviewers to `brigalow-approvers`.
3. Store the two database passwords in your password manager, then delete the private folder with `rm -r "$W"`.
4. Open the site, sign in and upload a script.

Group changes reach a browser at the next sign-in. The Azure CLI can take about 90 minutes.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The page doesn't load, or says access is denied | Your address isn't in `--allow`. Run the `app` stage again with every range you need |
| Microsoft says the reply address doesn't match | Compare the app registration's redirect address with `$B/auth/$ORG/entra/callback` |
| "Sign-in didn't finish" | The person isn't in any of the four groups, or their browser used the wrong account. They can choose **Use a different account** |
| A script says "The checks couldn't finish" | Look for errors in the sandbox resource group, whose name ends in `-sandbox` |
| A command returns `Forbidden` | You're missing the role for that step, or your Azure CLI token is older than the group change |

## Upgrading

Build the new image as in step 3, then apply database changes before starting it:

```bash
deploy --stage migrate
deploy --stage app --allow 203.0.113.10/32
```

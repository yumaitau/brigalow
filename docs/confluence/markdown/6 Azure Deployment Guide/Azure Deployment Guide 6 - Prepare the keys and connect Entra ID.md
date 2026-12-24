# Azure Deployment Guide 6 - Prepare the keys and connect Entra ID

## 6.1 Make the signing keys

Copy your certificate authority’s root certificate, in PEM format, to `$W/root.pem`. If you skip this, the next command creates a throwaway test authority instead.

``` bash
deploy --stage prepare

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/$1.json" "$2"; }
ORG=$(field state org); PROJECT=$(field state project); KEY=$(field state script_key)
B="https://brigalow.$(output domain)"
echo "$B"
```

The signing keys are made inside the HSM and can’t be copied out. `$B` is your site’s address.

**Check it worked.** The key type should say `RSA-HSM`:

``` bash
az resource show --subscription "$S" -g "$G" --namespace Microsoft.KeyVault --parent "vaults/$(output vaultName)" \
  --resource-type keys -n script-signing --query properties.kty -o tsv
```

## 6.2 Connect Microsoft Entra ID

![How Entra ID groups become Brigalow roles](images/entra-setup.png)

*Figure 1. How Entra ID groups become Brigalow roles*

Create the app registration. The address must match exactly.

``` bash
APP=$(az ad app create --display-name Brigalow --sign-in-audience AzureADMyOrg \
  --public-client-redirect-uris "$B/auth/$ORG/entra/callback" --query appId -o tsv)
az ad app update --id "$APP" --set groupMembershipClaims=SecurityGroup
az ad sp create --id "$APP" --query id -o tsv
```

Administrators finish the setup with the Azure CLI, so let it request tokens for this app:

``` bash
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
|----|----|
| `brigalow-submitters` | Upload files and download their own signed copies |
| `brigalow-approvers` | Read every upload, and approve other people’s |
| `brigalow-admins` | Manage people, projects and policies, and read every upload and the audit log |
| `brigalow-custodians` | Register signing keys. They can’t upload or approve |

Two more roles, **Auditor** and **Project administrator**, don’t have a group. Give them on the **Users** page.

``` bash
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

> **Note:** Entra ID leaves groups out of the sign-in for people who belong to more than about 200. They’ll have no roles from groups. Give them roles on Brigalow’s **Users** page instead.

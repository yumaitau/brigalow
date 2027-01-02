# Set up Brigalow in Azure

This guide takes you from an empty Azure subscription to a working script portal. Allow about an hour, plus however long your certificate authority takes to issue one certificate.

Everything runs in Australia East or Australia Southeast. Read [what gets created](../../deploy/azure/README.md) first.

## Before you start

You need:

- **Owner** on an Azure subscription
- permission in Microsoft Entra ID to create an app registration and groups
- a certificate authority that can issue a code-signing certificate, and its root certificate as a file. **If you don't know who that is, read [Get a signing certificate](signing-certificate.md) first.** For a trial, Brigalow can make a throwaway one
- the Azure CLI, Python 3.10 or later, OpenSSL and a copy of this repository

Run every command from the top folder of the repository, in one terminal window.

**Use a released version, and check that it's the real one.** Everything you install comes from this folder, so a changed copy would be trusted with your signing key. Clone the repository yourself, into a new folder. Don't use a folder or a ZIP file that somebody sent you, because changes can be hidden in one.

```bash
git fetch --tags && git checkout v1.123
git rev-parse HEAD     # a code of 40 letters and digits
```

In a fresh clone, the code stands for every file in the version. Ask whoever supplies Brigalow to you for it by another route, such as a phone call, and compare them. If they differ, stop. Do the same before each upgrade.

**From version 1.110 on, check every file as well.** Git's own code uses an older kind of fingerprint, SHA-1. This uses SHA-256, and finds added files too:

```bash
python3 -I -B scripts/release_files.py check
```

Do it before anything else, because it also reports files that later steps make. It ends with a second code. Compare that one in the same call. [Checking a release](../assurance/releases.md) says what it covers, and how to list what's in the images you build.

## 1. Choose names and make a private folder

```bash
az login
S=<subscription ID>
G=rg-brigalow
umask 077
W="$HOME/$G-setup"
mkdir "$W"
```

`$W` is a private folder in your home folder. It holds the IDs and settings Brigalow was set up with. **Don't lose it:** the site can't be changed or upgraded without it. If `mkdir` says it exists, you've started an installation with this name before. Carry on with that one, or choose another `G` for a second site.

## 2. Create the Azure resources

**If the site mustn't be on the internet at all,** or `10.60.0.0/16` is already used on a network you'll connect it to, don't run the last line below yet, because neither can be changed later. See *If the site mustn't be on the internet* in the *Azure Deployment Guide*, section 5.

```bash
deploy() { python3 deploy/azure/deploy.py --subscription "$S" --group "$G" --work "$W" --entra "$W/entra.json" "$@"; }

az group create --subscription "$S" -n "$G" -l australiaeast
deploy --stage azure
```

This takes 5 to 15 minutes, and should end with `created`.

You won't be asked for a password or shown one. The tool makes each password itself and puts it straight into Key Vault, which only Brigalow's own network can reach.

## 3. Build the images

```bash
output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
R=$(output registryName)

az acr build   --subscription "$S" -r "$R" -t brigalow:1 --platform linux/amd64 --target production \
  --build-arg COMMIT=$(git rev-parse HEAD) .
az acr build   --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
az acr import  --subscription "$S" -n "$R" -t postgres:16-alpine \
  --source docker.io/library/postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
```

The long code in the last line is the exact image that Brigalow was tested with. Jobs that use it get the database owner's password, so the tool doesn't accept another one.

## 4. Prepare the keys and the sandbox

Copy your certificate authority's root certificate, in PEM format, to `$W/root.pem`. If you skip this, the next command creates a throwaway test authority instead.

```bash
deploy --stage prepare

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/$1.json" "$2"; }
ORG=$(field state org); PROJECT=$(field state project); KEY=$(field state script_key)
B="https://brigalow.$(output domain)"
echo "$B"
```

The signing keys are made inside the HSM and can't be copied out. `$B` is your site's address.

## 5. Connect Microsoft Entra ID

Create the app registration. The address must match exactly.

```bash
APP=$(az ad app create --display-name Brigalow --sign-in-audience AzureADMyOrg \
  --public-client-redirect-uris "$B/auth/$ORG/entra/callback" "$B/orgs/$ORG/signed-out" --query appId -o tsv)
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

Let people sign in without each of them having to agree first. Many organisations don't let them, and then they see **Need admin approval**. This needs a Cloud Application Administrator or higher. It lets Brigalow see who someone is when they sign in, and nothing else:

```bash
az ad app permission grant --id "$APP" --api 00000003-0000-0000-c000-000000000000 --scope "openid profile"
```

Create one group for each role:

| Group | People in it can |
| --- | --- |
| `brigalow-submitters` | Upload files and download their own signed copies |
| `brigalow-approvers` | Read every upload, and approve other people's |
| `brigalow-admins` | Manage people, projects and policies, and read every upload and the audit log |
| `brigalow-custodians` | Register signing keys. They can't upload or approve |

For the whole organisation, **Auditor** and **Project administrator** don't have a group in `entra.json`, so give them on the **Users** page. For one project only, you can map groups to those roles with `--teams`.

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
echo 'deploy --stage app --allow 203.0.113.10/32 --without-review nothing' > "$W/app-command"   # keep this up to date
source "$W/app-command"
curl "$B/healthz"
```

The `app` stage rebuilds all of Brigalow's settings from the options you give it, so keep the whole command in that file. **If you leave out an option you had last time, it stops, tells you what you'd lose, and changes nothing.** To turn something off on purpose, add `--turn-off` with its name, once.

You should see `"status":"ok"`.

**A person approves every script to begin with.** That's what `--without-review nothing` in the command does. Keep it until someone outside your team has tested Brigalow's security. After that, your security team can choose to have the simplest scripts signed without a reviewer. [Decision 0010](../decisions/0010-without-review.md) explains each choice.

The site takes PowerShell scripts. To take [Office files with macros](../script-portal.md#office-files-with-macros) too, add `--macros` to the command. To take [programs and installers](../script-portal.md#programs-and-installers), add `--programs`. Both can wait until everything else works.

Brigalow checks 6 files at once, which is about as fast as Azure allows. [The script portal page](../script-portal.md#set-it-up) says how to go faster.

## 7. Give the script key a certificate

[Get a signing certificate](signing-certificate.md) explains what this is, where to get it and what to ask for.

**You can do most of this in the browser instead.** Sign in as a custodian, open **Keys** and follow **Set up signing**. When it asks for the key's ID, enter what `echo "$KEY"` shows. Check your authority first, as below. Whichever you choose, run the next block, because step 8 needs it.

Sign in as a custodian here too. This makes two files, `session.txt` and `session.json`, that work like a password for up to an hour. If you don't use them for 15 minutes they stop, and you run this block again.

```bash
az account get-access-token --subscription "$S" --scope "api://$APP/cli" --query accessToken -o tsv \
  | sed 's/^/header = "Authorization: Bearer /; s/$/"/' \
  | curl --fail --silent --show-error --config - --request POST --cookie-jar "$W/session.txt" "$B/auth/$ORG/entra/cli" > "$W/session.json"

python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["roles"])' "$W/session.json"

api() {
  curl --fail-with-body --silent --cookie "$W/session.txt" --header "Origin: $B" --header 'Content-Type: application/json' \
    --header "x-csrf-token: $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["csrf"])' "$W/session.json")" "$@"
}
```

**It should print `key_custodian` and `org_admin`.** If `curl` says `403`, or a role is missing, stop here. You aren't in that group, its ID in `entra.json` is wrong, or your Azure CLI token is older than the change. The first row of [If something goes wrong](#if-something-goes-wrong) has the steps.

Register the key and ask for a certificate request:

```bash
api "$B/v1/orgs/$ORG/projects/$PROJECT/keys" \
  --data "{\"remote_key\":\"$KEY\",\"algorithm\":\"rsa3072\",\"purpose\":\"intake\",\"offline\":false}"
api "$B/v1/orgs/$ORG/keys/$KEY/csr" --data '{"subject":"CN=Example Department Script Signing,O=Example Department"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["csr"])' > "$W/code-signing-request.csr"
```

**Keep a copy of `$W` where your Azure operators keep such things now**, before you wait for the certificate. Leave out `session.txt` and `session.json`, and `root.key` if it's there.

Send `code-signing-request.csr`, in your private folder, to your certificate authority. Ask for a **code signing** certificate, with the words in [What to ask for](signing-certificate.md#what-to-ask-for). The name you put in the subject is what people see as the publisher.

**Check your authority can be used, ideally before you order.** Brigalow can't check everything a certificate can say, and refuses a chain it can't check. Some government authorities say things it can't. Save each of your authority's issuing certificates in your private folder, `$W`, as `issuing-ca.der`, and its root as `root.pem`. Later, save your new certificate there as `script-signing.der`. Keep them out of the repository folder, so that checking your copy still works. Run these on each one:

```bash
for f in "$W/issuing-ca.der" "$W/root.pem" "$W/script-signing.der"; do
  [ -f "$f" ] || continue
  echo "== $f"
  openssl x509 -in "$f" -noout -text | grep -E 'critical|secp521r1'
  openssl x509 -in "$f" -noout -text | grep -A6 'Name Constraints' | grep DirName
done
```

Brigalow can use your authority if:

- every line with **critical** names one of **Key Usage**, **Basic Constraints**, **Name Constraints**, **Subject Alternative Name**, **Extended Key Usage** or **CRL Distribution Points**. The root is the exception: it can mark what it likes
- there's no **secp521r1** anywhere
- there's no **DirName** line. That means the authority limits which names it can issue, in a way Brigalow can't check

If not, Brigalow can't use that authority today. Stop here and ask whoever runs it.

**Using the throwaway authority from step 4?** Sign the request yourself, and leave `issuing-ca.der` out of the command that follows:

```bash
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > "$W/leaf.ext"
openssl x509 -req -in "$W/code-signing-request.csr" -CA "$W/root.pem" -CAkey "$W/root.key" -days 365 \
  -extfile "$W/leaf.ext" -outform DER -out "$W/script-signing.der"
```

When it comes back, save it and any issuing certificates in DER format, and load them with the signing certificate first:

```bash
python3 -c 'import json,sys; print(json.dumps({"chain": [list(open(f,"rb").read()) for f in sys.argv[1:]]}))' \
  "$W/script-signing.der" "$W/issuing-ca.der" > "$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/certificate" --data "@$W/chain.json"
api "$B/v1/orgs/$ORG/keys/$KEY/activate" --data '{}'
```

The last reply should include `"state":"active"`. If somebody else loaded the certificate, it says so instead, and nothing is activated. Look at the certificate on the key's page, and activate the key there.

## 8. Say who approves what

You need two policies: one for scripts that pass every check, and one for files a person must decide on. In the second, `role:approver` means anyone with the Approver role can decide, except on their own uploads.

```bash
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

To need two approvals, set `required` to 2. Policies can't be edited: create new ones with new names, then add `--policies new-auto,new-review` to `$W/app-command` and run it.

**To need two only for programs or Office files,** leave these as they are, create one more policy with `required` set to 2, and add `--program-policy` or `--macro-policy` with its name.

Without timestamps, signatures stop working when the certificate expires. [Add a timestamp service](../../deploy/azure/README.md#add-timestamps), then use `"timestamp": "required"`. [Name a second one](timestamps.md) as well, so that signing goes on when the first is away.

## 9. Finish

1. Remove yourself from `brigalow-custodians`. Custodians can't upload or approve.
2. Let people in. Either add them to `brigalow-submitters` and `brigalow-approvers`, or ask them to sign in once and give them a role on the **Users** page.
3. Store the private folder. Delete `$W/root.key` if it exists, along with `session.txt` and `session.json`. Nothing left in it is secret, but the next upgrade uses whatever it says, so keep it where only your Azure operators can change it. Then delete the copy on your computer with `rm -r "$W"`.
4. Open the site, sign in and upload a script.

Group changes reach a browser at the next sign-in. The Azure CLI can take about 90 minutes.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| "Nobody is an administrator here yet", or `403` in step 7 | Run the commands under this table. They compare the groups in Entra ID with the ones Brigalow was given, and say whether you're in them |
| "Files for this project can't be signed yet", or "Brigalow can't find the signing policy that uploads need" | Open **Policies**. It names the policy that's missing. Either it was never created (step 8), or its name is different from the one in `--policies`. Names have to match exactly, including capitals |
| **Waiting to sign**, or "The timestamp service isn't available", on every file | The address in the `url` file you gave `--tsa` is wrong, or Brigalow can't reach it. The log in the *Azure Deployment Guide*, section 13, names the server it tried. With [more than one](timestamps.md), none of them answers |
| The page doesn't load, or says access is denied | Your address isn't in `--allow`. Run the `app` stage again with every range you need |
| Microsoft says the reply address doesn't match | Compare the app registration's redirect address with `$B/auth/$ORG/entra/callback` |
| "You're in so many groups that your organisation's sign-in didn't list them" | Give them a role on the **Users** page. To fix it for everyone, see *If people are in many groups* in the *Azure Deployment Guide*, section 6 |
| "Need admin approval" | Run the `az ad app permission grant` command in step 5 |
| "You don't have access yet" | An administrator gives them a role on the **Users** page, or adds them to a group. Then they sign in again |
| "Sign-in didn't finish" | They took more than five minutes, or their browser used the wrong account. They can choose **Use a different account** |
| A file says "The checks couldn't finish" | Look for errors in the sandbox resource group, whose name ends in `-sandbox` |
| Every Office file or program says that, but scripts are fine | The sandbox image is old. Build it again as in step 3, then run the `app` stage |
| Brigalow says signing Office macros, or programs and installers, isn't turned on | `--macros` or `--programs` was missing the last time the `app` stage ran. Add it to `$W/app-command` and run that again |
| A command returns `Forbidden` | You're missing the role for that step, or your Azure CLI token is older than the group change |

**To check the groups,** run this in the same terminal window, or in a working session:

```bash
ME=$(az ad signed-in-user show --query id -o tsv)
for role in admins custodians submitters approvers; do
  given=$(field entra "$role")
  real=$(az ad group show -g "brigalow-$role" --query id -o tsv)
  [ "$given" = "$real" ] && same="same ID" || same="DIFFERENT: entra.json has $given, Entra ID has $real"
  echo "$role: $same, you're a member: $(az ad group member check -g "$real" --member-id "$ME" --query value -o tsv)"
done
```

- **If an ID is different,** put the one from Entra ID in `$W/entra.json` and run `source "$W/app-command"`.
- **If you aren't a member,** add yourself with `az ad group member add -g brigalow-admins --member-id "$ME"`.

Either way, run `az logout` and `az login`, then sign in to Brigalow again. Your old sign-in still has the old groups.

## Open a working session

Do this whenever you come back to change something.

1. Copy the private folder to your computer from wherever your team keeps it.
2. In the top folder of the repository, run this. Change the first three values to yours:

```bash
S=<subscription ID>
G=rg-brigalow
W=<path to the private folder>

az login
chmod -R go-rwx "$W"
output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
deploy() { python3 deploy/azure/deploy.py --subscription "$S" --group "$G" --work "$W" --entra "$W/entra.json" "$@"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/$1.json" "$2"; }
R=$(output registryName)
ORG=$(field state org); PROJECT=$(field state project); KEY=$(field state script_key)
APP=$(field entra client_id)
B="https://brigalow.$(output domain)"
```

3. To work with keys, policies or tokens, sign in to Brigalow too. Run the first block of commands in step 7, which makes `session.txt` and defines `api`. You get the roles you had when you last ran `az login`, so if you've just joined a group, run `az logout` and `az login` first.

When you finish, delete `session.txt` and `session.json`. If anything else in the folder changed, store the new copy. Then delete the folder from your computer.

## Upgrading

Note the time and the version you have now (`git describe --tags --always`), in case you need to go back. Read [what each version changes](../changes.md). **Clone the repository again, into a new folder,** then get the new version with `git checkout v1.123` and check it, as in *Before you start*. Your private folder stays where it is. Open a working session in the new folder, and check that nothing is **Checking**. Build both images as in step 3, then apply database changes before starting the new version:

```bash
deploy --stage migrate && source "$W/app-command"
```

If the update fails, the new version isn't started. The command waits up to 12 minutes for Azure to hand over what went wrong, then shows it. If the new version doesn't start, the command says so and the old one keeps running. If the update changed the database, fix it straight away, because the old version can't start again once it stops.

**Turning on `--macros` or `--programs` for the first time?** Do all of this first, then add the option to `$W/app-command` and run it again. An old sandbox image can't scan those files, and programs need database migration 19.

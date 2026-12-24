# Azure Deployment Guide 12 - Finish, and come back later

## 12.1 Finish the installation

1.  Remove yourself from `brigalow-custodians`. Custodians can’t upload or approve.
2.  Let people in. Either add them to `brigalow-submitters` and `brigalow-approvers`, or ask them to sign in once and give them a role on the **Users** page.
3.  Store the private folder. Delete `$W/root.key` if it exists, along with `session.txt` and `session.json`. Nothing left in it is secret, but the next upgrade uses whatever it says, so keep it where only your Azure operators can change it. Then delete the copy on your computer with `rm -r "$W"`.
4.  Open the site, sign in and upload a script.

Group changes reach a browser at the next sign-in. The Azure CLI can take about 90 minutes.

## 12.2 Open a working session

Do this whenever you come back to change something.

1.  Copy the private folder to your computer from wherever your team keeps it.
2.  In the top folder of the repository, run this. Change the first three values to yours:

``` bash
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

3.  To work with keys, policies or tokens, sign in to Brigalow too. Run the first block of commands in section 9, which makes `session.txt` and defines `api`. You get the roles you had when you last ran `az login`, so if you’ve just joined a group, run `az logout` and `az login` first.

When you finish, delete `session.txt` and `session.json`. If anything else in the folder changed, store the new copy. Then delete the folder from your computer.

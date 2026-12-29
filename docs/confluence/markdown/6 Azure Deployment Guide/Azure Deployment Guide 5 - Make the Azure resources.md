# Azure Deployment Guide 5 - Make the Azure resources

## 5.1 Choose names and make a private folder

``` bash
az login
S=<subscription ID>
G=rg-brigalow
umask 077
W="$HOME/$G-setup"
mkdir "$W"
```

`$W` is a private folder in your home folder. It holds the IDs and settings Brigalow was set up with. **Don’t lose it:** the site can’t be changed or upgraded without it. If `mkdir` says it exists, you’ve started an installation with this name before. Carry on with that one, or choose another `G` for a second site.

| Name | What it is | Example |
|----|----|----|
| `S` | Subscription ID | From `az account show` |
| `G` | Resource group. A second one ending in `-sandbox` is made later | `rg-brigalow` |
| `W` | Private folder on your computer | Made for you |

## 5.2 Create the resources

``` bash
deploy() { python3 deploy/azure/deploy.py --subscription "$S" --group "$G" --work "$W" --entra "$W/entra.json" "$@"; }

az group create --subscription "$S" -n "$G" -l australiaeast
deploy --stage azure
```

This takes 5 to 15 minutes, and should end with `created`.

You won’t be asked for a password or shown one. The tool makes each password itself and puts it straight into Key Vault, which only Brigalow’s own network can reach.

**Check it worked.** This should list a vault, a registry, a database, a virtual network, an identity, a Log Analytics workspace, a Container Apps environment and a few supporting items:

``` bash
az resource list --subscription "$S" -g "$G" --query "[].{name:name, type:type}" -o table
```

## 5.3 Build the images

``` bash
output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
R=$(output registryName)

az acr build   --subscription "$S" -r "$R" -t brigalow:1 --platform linux/amd64 --target production .
az acr build   --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
az acr import  --subscription "$S" -n "$R" --source docker.io/library/postgres:16-alpine -t postgres:16-alpine
```

Azure does the building, so you don’t need Docker. The first image takes six to eight minutes.

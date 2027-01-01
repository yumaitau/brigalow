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

**If the site mustn’t be on the internet at all,** or `10.60.0.0/16` is already used on a network you’ll connect it to, don’t run the last line below yet, because neither can be changed later. See *If the site mustn’t be on the internet* in the *Azure Deployment Guide*, section 5.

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

## 5.3 If the site mustn’t be on the internet

Do this **instead of** the `deploy --stage azure` command above. Azure fixes both choices when it makes the network, so they can’t be changed later:

``` bash
deploy --stage azure --internal --network 10.61.0.0/16
```

`--internal` gives the site an address on its own private network and no other. `--network` is only needed if something you’ll connect it to already uses `10.60.0.0/16`. It has to be a private range ending in `/16`.

Then your network team needs to do two things:

1.  **Connect that network to yours,** with network peering, a VPN or ExpressRoute. It’s called `brigalow-net`.

2.  **Make the site’s name work.** The tool makes a private DNS zone named after the site, with the right address in it. Link the zone to your own Azure networks. If you run your own DNS, forward that name to Azure instead. These show the name and the address:

    ``` bash
    output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
    output domain; output siteAddress
    ```

**Ask them to let your networks reach that one address, on port 443, and nothing else in `brigalow-net`.** A connected network could otherwise try Brigalow’s database and key vault. Both still need a password or a role, but nobody else has a reason to knock.

From section 8 on, run the commands from a computer that’s on your network, because the site won’t answer anywhere else. Use your private ranges with `--allow`, such as `--allow 10.0.0.0/8`. People still sign in with Microsoft in their own browser, so their computers need to reach that. Build pipelines have to run on your network too, on your own agents.

These parts of Azure stay on the internet, and only accept people and systems with a role on them: the image registry, Azure’s own management service, the logs, and the endpoint for Microsoft Sentinel if you use it. Section 11 has options that close some of them.

## 5.4 Build the images

``` bash
output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
R=$(output registryName)

az acr build   --subscription "$S" -r "$R" -t brigalow:1 --platform linux/amd64 --target production \
  --build-arg COMMIT=$(git rev-parse HEAD) .
az acr build   --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
az acr import  --subscription "$S" -n "$R" -t postgres:16-alpine \
  --source docker.io/library/postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
```

The long code in the last line is the exact image that Brigalow was tested with. Jobs that use it get the database owner’s password, so the tool doesn’t accept another one.

Azure does the building, so you don’t need Docker. The first image takes six to eight minutes.

# Checking a release, and saying what's in it

You build Brigalow yourself, from its source. So what has to be genuine is your copy of the source, and what you have to list is what's in the images you built.

**Nobody signs Brigalow's releases yet.** The files below show whether your copy is complete and unchanged. They can't show who made it. That's why you compare one code with whoever supplied it, by another route.

## What comes with each version

From version 1.110 on, each published version has a folder in the source, `docs/releases/<version>`:

| File | What's in it |
| --- | --- |
| `SHA256SUMS` | A SHA-256 checksum for every file in the source, and for the two files below. It doesn't cover file permissions or empty folders |
| `inventory.cdx.json` | Every library, font and base image, with versions, licences and checksums, in the CycloneDX 1.6 format. Most scanners can read it (ism-1730) |
| `build-record.json` | The last commit before these files were added, when the version was put together, the tools, the exact base images, and what isn't fixed to one version. It says itself that it isn't signed (ism-2056) |

## Check your copy

Do this in a **fresh clone, in a new folder,** each time you install or upgrade. A folder that's been used has other files in it, and the check says so.

1. Compare Git's own code for the version, `git rev-parse HEAD`, with whoever supplies Brigalow to you, by another route such as a phone call. **Don't leave this out.** A changed copy could bring a changed checker.
2. Check every file:

   ```bash
   python3 -I -B scripts/release_files.py check
   ```

   It needs Python 3.10 or later and no network. It looks for files that were changed, taken out **or added**, because an added file could end up in an image too. `-I -B` keeps Python from running anything else in that folder.
3. It ends with a code. Compare that in the same call. Git's code uses SHA-1, and this one uses SHA-256.

If anything differs, don't build that copy.

**Without our checker,** `sha256sum --check --quiet docs/releases/<version>/SHA256SUMS` compares the same files, and `sha256sum` on that list itself gives the same code. It doesn't notice added files.

A version that has no list isn't published, or is older than 1.110.

## List what's in your images

Debian's and Microsoft's own packages are the newest on the day you build, so no list of ours can name them. After you've built the images, with [Syft](https://github.com/anchore/syft) installed:

```bash
export SYFT_REGISTRY_AUTH_AUTHORITY="$R.azurecr.io" SYFT_REGISTRY_AUTH_USERNAME=00000000-0000-0000-0000-000000000000
export SYFT_REGISTRY_AUTH_PASSWORD=$(az acr login --subscription "$S" -n "$R" --expose-token --query accessToken -o tsv)
image() { echo "$R.azurecr.io/$1@$(az acr repository show --subscription "$S" -n "$R" --image "$1:$2" --query digest -o tsv)"; }
python3 scripts/release_files.py built "$(image brigalow 1)" "$(image brigalow-sandbox 1)" --output "$W/images-$(date +%F)"
unset SYFT_REGISTRY_AUTH_PASSWORD
```

If you use the Windows sandbox, add `"$(image brigalow-sandbox windows)"`. We've tried `built` with a public image, and not yet with a registry in Azure.

It writes one CycloneDX file for each image, and `images.json` with the exact images, a checksum for each list, and the version in this folder when you ran it. Run it straight after you build, so that this is the version the images came from. Keep the folder with your build log. Give the lists to your vulnerability scanner, and make new ones each time you build.

**Syft downloads nothing of yours.** It reads the images from your registry. It may ask its makers' site whether there's a newer Syft: `export SYFT_CHECK_FOR_APP_UPDATE=false` turns that off.

## What this doesn't do

- **It doesn't prove who published a version.** A signature would, and that needs a certificate that we don't have yet.
- **Two builds of one version aren't the same, byte for byte.** The packages and the time differ.
- The commands for building are in the guide, so nobody else's computer takes part in your build, apart from the sources in [Connections](connections.md#while-you-install-or-upgrade).

## Where a signature would come from

**Nothing below has been done for a real version.** Somebody first has to decide who signs, with which certificate, and where its key is. The steps are ready, and use only what Brigalow already has:

1. `scripts/offline.py pack` with `--inventory` makes everything a version needs in one folder: the images, the source, a list of what's in each image, and `SHA256SUMS` for all of it.
2. `brig sign --format cms` signs `SHA256SUMS`. The key stays in the publisher's HSM, and the policy can ask for a second person and a timestamp. That gives `SHA256SUMS.p7s`, which goes next to the folder and not in it.
3. Whoever gets it runs `brig verify --ca-file publisher-root.pem --signature SHA256SUMS.p7s SHA256SUMS`, then `offline.py check`. The root certificate has to come by another route.

## For whoever publishes a version

After the last commit, and before the tag: `python3 scripts/release_files.py make`, commit `docs/releases/<version>`, then tag that commit. It refuses to write a version twice, or when something isn't saved. Read the code it prints to the people who ask for it, and never send it by the same route as the source.

# Checking a release, and saying what's in it

You build Brigalow yourself, from its source. So what has to be genuine is your copy of the source, and what you have to list is what's in the images you built.

**Nobody signs Brigalow's releases yet.** The files below show whether your copy is complete and unchanged. They can't show who made it. That's why you compare one code with whoever supplied it, by another route.

## What comes with each version

From version 1.110 on, each published version has a folder in the source, `docs/releases/<version>`:

| File | What's in it |
| --- | --- |
| `SHA256SUMS` | A SHA-256 checksum for every file in the source, and for the two files below |
| `inventory.cdx.json` | Every library, font and base image, with versions, licences and checksums, in the CycloneDX 1.6 format. Most scanners can read it (ism-1730) |
| `build-record.json` | The commit, when the version was put together, the tools, the exact base images, and what isn't fixed to one version. It says itself that it isn't signed (ism-2056) |

## Check your copy

```bash
python3 scripts/release_files.py check
```

It needs Python 3.10 or later and no network. It looks for files that were changed, taken out **or added**, because an added file could end up in an image too. Then it prints a code. **Ask whoever supplies Brigalow to you for that code by another route, such as a phone call, and compare.** One code covers every file.

If it finds anything, don't build that copy. Clone the repository again, into a new folder.

A version that has no list isn't published, and the command says so.

## List what's in your images

Debian's and Microsoft's own packages are the newest on the day you build, so no list of ours can name them. After you've built the images, with [Syft](https://github.com/anchore/syft) installed:

```bash
image() { echo "$R.azurecr.io/$1@$(az acr repository show --subscription "$S" -n "$R" --image "$1:1" --query digest -o tsv)"; }
az acr login --subscription "$S" -n "$R"
python3 scripts/release_files.py built "$(image brigalow)" "$(image brigalow-sandbox)" --output "$W/images-$(date +%F)"
```

`$S`, `$R` and `$W` are from the [setup guide](../guides/azure-setup.md). It writes one CycloneDX file for each image, and `images.json` with the exact images, the commit and a checksum for each list. Keep the folder with your build log. Give the lists to your vulnerability scanner, and make new ones each time you build.

**Syft downloads nothing of yours.** It reads the images from your registry. It may ask its makers' site whether there's a newer Syft: `export SYFT_CHECK_FOR_APP_UPDATE=false` turns that off.

## What this doesn't do

- **It doesn't prove who published a version.** A signature would, and that needs a certificate that we don't have yet.
- **Two builds of one version aren't the same, byte for byte.** The packages and the time differ.
- The commands for building are in the guide, so nobody else's computer takes part in your build, apart from the sources in [Connections](connections.md#while-you-install-or-upgrade).

## For whoever publishes a version

After the last commit, and before the tag: `python3 scripts/release_files.py make`, commit `docs/releases/<version>`, then tag that commit. It refuses to write a version twice, or when something isn't saved. Read the code it prints to the people who ask for it, and never send it by the same route as the source.

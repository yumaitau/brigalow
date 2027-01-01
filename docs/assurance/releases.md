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

- **It doesn't prove who published a version.** A signature would. The steps below are ready and tested, and we don't have a certificate to do them with.
- **Two builds of one version aren't the same, byte for byte.** The packages and the time differ.
- The commands for building are in the guide, so nobody else's computer takes part in your build, apart from the sources in [Connections](connections.md#while-you-install-or-upgrade).

## Where a signature would come from

**No version is signed yet.** Three things are still open: who signs, with which certificate, and where its key is. So you can't follow this section with a real version today.

The steps themselves work. We tried them on 1 January 2027 with a throwaway certificate authority and a throwaway key in software, both made for the test. [What we tried](#what-we-tried) says exactly what.

One signature covers everything. It's on `SHA256SUMS`, the list of every file in the folder that `scripts/offline.py pack` makes: the images, a list of what's in each, and the source. The signature is a file next to that folder, `SHA256SUMS.p7s`.

### Check a signed version

This is for whoever gets a version. You need OpenSSL 3.0 or later, `sha256sum` and Python 3.10 or later. **You don't need Brigalow.**

Put these three in one place:

| What | Where it comes from |
| --- | --- |
| The folder, here called `brigalow-folder` | The publisher |
| `SHA256SUMS.p7s` | The publisher, with the folder |
| `publisher-root.pem`, the publisher's root certificate | **Another route.** With it you get the fingerprint of the certificate that signs |

**1. Check who signed the list.**

```bash
openssl cms -verify -binary -inform DER -in SHA256SUMS.p7s -content brigalow-folder/SHA256SUMS \
  -CAfile publisher-root.pem -no-CApath -no-CAstore -purpose any -signer signer.pem -out /dev/null &&
openssl x509 -in signer.pem -noout -subject -enddate -fingerprint -sha256
```

It has to say **CMS Verification successful**. Then compare the fingerprint with the one you were given. **If it's different, stop,** even though OpenSSL was satisfied. Anyone else with a certificate from the same authority gets that far too.

Don't leave out `-no-CApath -no-CAstore`. Without them, OpenSSL also accepts every authority that your computer trusts.

**2. Check the files.**

```bash
cd brigalow-folder
sha256sum --check --strict SHA256SUMS
python3 -I offline.py check .
```

Keep this order. `offline.py` is one of the files that the first command checks. The last line says which version it is, so make sure that it's the one you asked for. An older version has a good signature as well.

If you already have a `brig` that you trust, it can do step 1. Compare the fingerprint after `cert_sha256_hex`, in the same way:

```bash
brig verify --ca-file publisher-root.pem --signature SHA256SUMS.p7s --json brigalow-folder/SHA256SUMS
```

Don't use the `brig` from the version you're checking.

**If you work from a clone,** compare its list with the signed one. This says nothing when they're the same. Then [check your copy](#check-your-copy) against that list:

```bash
tar -xzOf brigalow-folder/source.tar.gz "brigalow-<version>/docs/releases/<version>/SHA256SUMS" | cmp - docs/releases/<version>/SHA256SUMS
```

| What you see | What to do |
| --- | --- |
| **CMS Verification failure**, with **certificate has expired** | The signature has no timestamp that OpenSSL can use. Use `brig verify` with `--tsa-ca-file` and the timestamp service's root certificate. Without a timestamp, ask for a newer signature |
| **CMS Verification failure**, with anything else | The list changed, or somebody else signed it. Don't use the folder. Tell the publisher |
| **unknown option** `-no-CAstore` | That's an older OpenSSL, or the one that comes with a Mac. Use OpenSSL 3.0 or later |
| **FAILED** after a file's name | That file changed. Get the folder again |

None of this says whether the certificate was revoked. Ask the publisher, or give `brig verify` the authority's list with `--crl-file`.

The files inside the folder say `"signed": false`. They were written before anybody signed the list.

### What we tried

| What | How | Result |
| --- | --- | --- |
| The commands above, exactly as they're written, in an empty place with only those three things | `crates/brig/tests/release.rs`, with Brigalow's own signing code and a key in software | Accepted by OpenSSL and by `brig` |
| The same signature, on clean Linux computers (containers) with no network and no Brigalow | By hand, on Debian 13 with OpenSSL 3.5. On Debian 12 with OpenSSL 3.0, which had no Python, so without `offline.py` | Accepted. Refused after the list changed |
| `brig sign --format cms` with a running server, a database and a timestamp | `crates/brigalow-server/tests/identity.rs` | Accepted by the same commands |
| A changed list, a changed file, a signer from another authority, and an expired certificate with no timestamp | The same tests | Refused |
| A signature with a timestamp, after the certificate ended | The server test, with a later date | Accepted by Brigalow's own check with the timestamp service's root certificate, and refused without it |
| Another signer from the same authority | The same tests | OpenSSL and `brig` accept it. **Only the fingerprint shows it** |
| The command for the publisher, from start to finish | `scripts/test_release_command.py`, with stand-ins for Docker, Syft and `brig` | Works, and changes no tag |

**We haven't tried** a key in an HSM, a certificate from a real authority, a policy that needs a second person, or a real version's folder.

## For whoever publishes a version

1. In the last commit, give the version its date in `docs/changes.md`. Set `released` in `docs/documents/documents.json`. Put the version after `git checkout` in the [Azure guide](../guides/azure-setup.md) and in SOP 14's source.
2. Run `python3 scripts/release_files.py make`, and commit `docs/releases/<version>`. It refuses to write a version twice, or when something isn't saved.
3. **Make a fresh clone of that commit.** See whether it's ready. This changes nothing, and lists what's missing:

   ```bash
   python3 scripts/release.py --context default --output ../release/brigalow-folder
   ```

4. Add `--pack` to pack the folder. That takes a while, and needs Docker and [Syft](https://github.com/anchore/syft). It ends with the command that signs the list. Add these to get that command complete:

   | Option | What it is |
   | --- | --- |
   | `--server`, `--org`, `--project`, `--policy` | Where you sign, as for `brig sign` |
   | `--ca-file` | The server's root certificate, if it's from your own authority |
   | `--platform` | The servers it's for. It's `linux/amd64` if you leave it out |

5. Whoever signs runs that command, with an API token in `BRIGALOW_TOKEN`. The key stays in the publisher's HSM. Let the policy ask for a second person and a timestamp. **Without a timestamp, the signature stops counting when the certificate ends.**
6. Check the signature:

   ```bash
   python3 scripts/release.py --output ../release/brigalow-folder --root publisher-root.pem --signer "<fingerprint>"
   ```

   Add `--brig` with the path of a `brig` to check with that as well. It ends with the steps that a person does by hand: trying it on another computer, getting the owner's yes, and then the tag.

**`release.py` never signs, tags, pushes or publishes, and it never needs a private key.** It stops if something isn't saved, if the version isn't the same everywhere, or if there's a tag already.

Send the root certificate, the fingerprint and Git's code by another route than the folder.

If nobody signs a version, it's published as before. Do steps 1 and 2, tag that commit, and read the code that `make` prints to the people who ask for it.

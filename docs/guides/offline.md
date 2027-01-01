# Install without internet access

Brigalow can run on a network that isn't connected to the internet. You prepare a folder on a computer that is, carry it across, and install from that. **This is for Docker or Kubernetes with your own HSM.** The Azure installation needs Azure's own services.

For every change, a test packs the folder, cuts Docker off from the internet, and installs from the folder on the same Linux computer, with a software HSM standing in for yours ([AT-OPS-07](../acceptance-tests.md)). **We haven't tried it with a real HSM, on Kubernetes, with a registry that needs a sign-in, or through a gateway between networks. We haven't upgraded that way either.**

## What you need

| Where | What |
| --- | --- |
| On the connected computer | Docker, Git, Python 3.10 or later, and about 15 GB of space |
| On the other network | A Linux server with Docker, your own image registry, a PostgreSQL 16 server with TLS, a sign-in service (OpenID Connect), a certificate for the site, and your HSM |
| To carry it | About 2 GB |

## 1. Pack the folder

1. Get the version you want, in a fresh clone, and [check it](../assurance/releases.md#check-your-copy).
2. If your HSM needs its maker's module, build your own image now, because that usually needs downloads too. Start from Brigalow's image and add the module. The [production reference](../../deploy/production/README.md#build-and-qualify) says what it needs.
3. Pack it. Name the Docker context yourself. `docker context ls` lists them:

   ```bash
   python3 scripts/offline.py pack --context default --output ../brigalow-to-carry
   ```

   | Option | Use it if |
   | --- | --- |
   | `--app-image example-brigalow-hsm:1` | You built your own image in step 2 |
   | `--platform linux/arm64` | Your servers aren't the usual `linux/amd64` |
   | `--inventory` | You want a list of what's in each image, for your vulnerability scanner. It needs Syft |

4. It ends with a code. Write it down, and send it to whoever installs it **by another route than the folder.**

The folder has the three images, the whole source with every document, and a checksum for each file. **Nobody has signed it.** The code is what shows that it arrived as it left.

## 2. Carry it across

Follow your own rules for moving files between networks. Then, on the other side, **in this order:**

1. Work out the code yourself, and compare it with the one that was sent to you:

   ```bash
   cd brigalow-to-carry
   sha256sum SHA256SUMS
   ```

   **If it's different, stop.**
2. Check every file against that list:

   ```bash
   sha256sum --check --strict SHA256SUMS
   ```

3. Look for files that somebody added:

   ```bash
   python3 -I offline.py check .
   ```

**Don't run `offline.py` before the first two.** It travels in the folder as well, so a changed copy could say that everything is fine. `sha256sum` was on your computer already.

## 3. Put the images in your registry

If your registry needs a sign-in, do that first, with `docker login registry.example:5000`. Then:

```bash
python3 -I offline.py load . --context default --registry registry.example:5000
```

It ends with three lines that start with `export`. They're the exact names of the images. Keep them with your change record.

## 4. Install it

1. On the server that will run Brigalow, run the three `export` lines, then get the images:

   ```bash
   docker pull "$BRIGALOW_IMAGE"
   docker pull "$BRIGALOW_PROXY_IMAGE"
   ```

2. Take the source out of the folder, and follow the [production reference](../../deploy/production/README.md) from there:

   ```bash
   tar -xzf source.tar.gz
   cd brigalow-*/
   ```

Four things are different from a connected network:

- **Add `--pull never`** when you start it, so that Docker never looks for an image anywhere else.
- **Don't build the sandbox.** `$BRIGALOW_SANDBOX_IMAGE` is it. People need it to upload files, and you have to run and isolate it yourself: [how it's connected](../script-portal.md#set-it-up). There's no ready-made way to run it outside Azure yet.
- **Leave out what needs the internet:** a public timestamp service, threat lists from outside, and email through Microsoft. Use a timestamp service on your own network, and [a second one](timestamps.md) if you have it, on another server. Without one, signatures stop working when the certificate ends.
- **Brigalow has to reach your sign-in service.** It needs that for people to sign in.

## Keep it current

- **The malware list is from the day you packed it.** Pack and carry a new folder at least once a month, even if Brigalow's version is the same, and load the new sandbox image.
- **To upgrade,** pack the new version, load it, back up the database, and follow [Operations](../operations.md#upgrade).

## If something goes wrong

| What you see | What to do |
| --- | --- |
| **has no list of checksums, so it isn't a published version** | Get a version with a tag. To try the steps with something else, add `--not-published`. Never install that for real |
| **File exists**, when you pack | `--output` has to be a folder that isn't there yet |
| **This isn't the folder that was packed** | Copy it again. If it happens twice, something on the way changes files, such as a scanner |
| **didn't take** one of the images | Sign in to your registry with `docker login`, and run `load` again. It's safe to repeat |
| **The registry didn't give one digest** | Look at the image in your registry, and push it again |
| **http: server gave HTTP response to HTTPS client** | Your registry has no TLS. Give it a certificate. Don't tell Docker to do without |

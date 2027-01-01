# Keep signing when a timestamp service is away

A timestamp shows that a file was signed before its certificate ended. Without one, the signature stops working on that day. The timestamp comes from a service outside Brigalow, so if that service is away, nothing that needs a timestamp can be signed.

You can name up to four services. Brigalow asks the first one. If it doesn't answer, Brigalow asks the next.

You need to be the person who runs the Brigalow server, because this is set up in its settings. **With one service, nothing changes:** your settings work as they are, and you don't have to do anything when you upgrade.

## Choose a second service

- **Choose another provider.** Two addresses of one provider are often away together, and Brigalow can't tell that they belong together. It only refuses the same address twice.
- **It has to use HTTPS and always sign with the same certificate.** Brigalow trusts only the one certificate you give it. Some public services switch between several, and Brigalow refuses those.
- **The computers that check your files have to trust its root certificate too,** as they do for the first one. Otherwise a file with its timestamp may not work there, at the latest when your signing certificate ends. Sign a file with the new service alone, and check it on one of your computers, before you rely on it.
- **Ask where it is.** It gets a fingerprint of each signature it's asked about, and never a file. That may be outside Australia.
- **Have your network team allow it.** Each service is another outgoing connection. If the firewall blocks the second one, you only find out when the first one is away.

## Set it up with Docker or Helm

The settings are in `config.toml`. With Docker, it's in the private config folder. With Helm, it's in the Secret that `existingSecret` names, and each service's address has to be in `networkPolicy.egress` as well.

One service looks like this:

```toml
[tsa]
url = "https://timestamp.example/rfc3161"
signer_file = "/run/brigalow/tsa-signer.pem"
anchors = ["/run/brigalow/tsa-root.pem"]
```

For more than one, write `[[tsa]]` with two brackets for each, **also for the one you had**. They're asked in the order they're in the file:

```toml
[[tsa]]
url = "https://timestamp.example/rfc3161"
signer_file = "/run/brigalow/tsa-signer.pem"
anchors = ["/run/brigalow/tsa-root.pem"]

[[tsa]]
url = "https://time.another.example/tsa"
signer_file = "/run/brigalow/tsa-2-signer.pem"
anchors = ["/run/brigalow/tsa-2-root.pem"]
```

| Setting | What it is | If you leave it out |
| --- | --- | --- |
| `url` | The service's address. It has to start with `https://` | Brigalow doesn't start |
| `signer_file` | The one certificate the service signs with, as PEM or DER | Brigalow doesn't start |
| `anchors` | The root certificates that one leads to. One file for each | Brigalow doesn't start |
| `tls_ca_file` | The certificate authority for the HTTPS connection, as PEM. Only for a service with a private one | The public authorities are used |

Put the certificate files next to `config.toml`, and restart Brigalow.

## Set it up on Azure

1. Make a folder for the second service with `url`, `signer.pem` and `root.pem`, like [the one for the first](../../deploy/azure/README.md#add-timestamps).
2. Add another `--tsa` to `$W/app-command`, after the first, and run it:

   ```bash
   --tsa "$W/timestamps" --tsa "$W/timestamps-2"
   ```

The order is the order they're asked in. Leave both there. If a later run has only one, it stops and changes nothing, unless you add `--turn-off second-tsa` to say that you mean it.

## Check the second one works

1. Put the second service first, and start Brigalow with that.
2. Sign a harmless file. Its entry in the **Audit log** says **Timestamp from** and the second service's name.
3. Check the signed file on a computer that will use it.
4. Put them back in the order you want.

Do this again every few months. A service that nobody uses can change its certificate without you noticing.

## What happens when one is away

- Brigalow waits up to 5 seconds for an answer. Then it asks the next one straight away.
- For the next 5 minutes, it asks the one that failed last. After that, the next file to be signed tries it in its usual place again. If it answers, it's back. You don't have to do anything.
- If none of them answers, Brigalow asks them all again, up to four times in all. That takes 45 seconds at most, however many there are.
- Then it's the same as with one service. An uploaded file waits for up to 24 hours, with its approval. A hash that a build sent fails, and the build can send it again.

That's for policies that need a timestamp. A policy with **Add one if the service is up** signs the file without one if no service gives a good answer.

None of these times can be changed. Brigalow forgets which one was away when it restarts.

**Each signature has one timestamp,** from whichever service answered. Nothing is signed twice.

## Find out which service was used

| Where | What it says |
| --- | --- |
| **Audit log** | **Timestamp from** and the service's name, on the line about the signed file. In the SIEM it's `Details.timestamp_service` |
| The server's own log | `this timestamp service didn't answer, so the others are asked first for a while`, then `timestamps come from this service for now`, and `this timestamp service works again` once it's back. `host` is the service |

One outage is one line there, and not one for each file. If two services have the same host name, such as two behind one gateway, the name ends in `(service 1)` or `(service 2)`: its place in your settings.

`/healthz` doesn't check timestamp services.

## If it says that a service answered wrongly

The log says `a timestamp service sent an answer that can't be trusted`. The audit log says it too, on the line that says the file was signed, failed or has to wait, and the SIEM has the name in `Details.timestamp_untrusted`.

**This isn't an outage.** The service answered, and the answer was signed by somebody else, was about something else, had the wrong time, or had been changed. Brigalow never uses an answer like that, and doesn't ask that service again for the same file.

It does ask the next one. Somebody who can change a service's answers can block them too, and then Brigalow would ask the next one anyway. So stopping there wouldn't protect you, and each service is checked against its own certificate. **If no other service gives a good answer, the file isn't signed,** and it doesn't wait. It has to be uploaded and approved again.

Find out why, even if files are still being signed:

1. **Has the service changed its certificate?** That's the usual reason. Look on the provider's own site, or ask them. Don't take a new certificate from the answer itself, or from an email.
2. **Does every service answer wrongly?** Then look at this server's clock. More than 5 minutes out is too much.
3. **Is something in between changing it,** such as a firewall that opens encrypted traffic? Ask your network team.
4. **If it's none of those, tell your security team.** Somebody may be changing the answers. Take that service out of the settings until you know.

If the provider has changed its certificate, replace `signer_file`, and the file in `anchors` if that changed too. On Azure, those are `signer.pem` and `root.pem` in the folder you gave `--tsa`. Then restart Brigalow, or run `app-command`.

To be told about it, watch for `Details.timestamp_untrusted` in your SIEM. In Sentinel:

```kusto
Brigalow_CL | where isnotempty(Details.timestamp_untrusted)
```

## If Brigalow doesn't start

The log has a line that ends in one of these. If it starts with `timestamp service configuration rejected`, `service` says which one it is, and the first in the file is 1.

| What it says | What to do |
| --- | --- |
| `cannot read certificate file` | The path is wrong, or Brigalow isn't allowed to read the file |
| `invalid TSA configuration` | The address doesn't start with `https://`, or a certificate file has something else in it |
| `another timestamp service has the same address` | Take one out, or use another provider |
| `tsa needs from one to four timestamp services` | There are more than four, or none |
| `invalid configuration file at line` | Check the brackets. Every service needs `[[tsa]]`, and you can't have `[tsa]` as well |

## Check old files

A file's timestamp can come from any of your services. So `brig verify` needs the root certificate of each. Put them in one file, one after the other:

```bash
cat timestamp-root.pem timestamp-2-root.pem > timestamp-roots.pem
brig verify --ca-file root.pem --tsa-ca-file timestamp-roots.pem Get-Report.ps1
```

**Keep the root certificate of a service you stop using.** You still need it for the files it gave a timestamp.

## If you go back to an earlier version

A version before 1.120 doesn't start with more than one service. It also doesn't start with a database that 1.120 has changed, whatever you use timestamps for. So going back means going back to the copy of the database from before the upgrade as well. SOP 14 has the steps. For the timestamps:

- **With Docker or Helm,** leave one service in `config.toml`, and write `[tsa]` with one bracket.
- **On Azure,** take out the second `--tsa` in `app-command`, and add `--turn-off second-tsa` for that one run.

Files that are signed already keep their timestamps, whichever service they came from.

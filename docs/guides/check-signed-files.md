# Check a signed file without Windows

`brig verify` says whether a file's signature is good, and who signed it. It works on Linux, macOS and Windows, and never contacts Brigalow or the internet. Use it in a build pipeline, or to check files on a computer that isn't running Windows.

On Windows, you can also use `Get-AuthenticodeSignature`.

## What you need

- **The `brig` tool.** It's inside the Brigalow image. Or build it with `cargo build --release -p brig`.
- **Your certificate authority's root certificate**, as a `.pem` or `.der` file. Get it from the people who run it, not from whoever sent you the file.

## Check a file

```bash
brig verify --ca-file root.pem Get-Report.ps1
```

If the file is good, you'll see who signed it:

```text
Verified PowerShell Authenticode signature
  Subject:   CN=Example Code Signing,O=Example
  Issuer:    CN=Example Code Signing Root,O=Example
  Algorithm: Rsa3072 with SHA-256
  Timestamp: there is one, but it wasn't checked. Add --tsa-ca-file to check it
  SHA-256:   6d0c...
This doesn't check whether the certificate has been revoked. Add --crl-file to check that.
```

The last line with a number is the file's own SHA-256. `Algorithm` says which hash the signature uses, and that can be SHA-384 or SHA-512 if the policy asked for it.

**Read the Subject line.** The check passes for anything your certificate authority issued a signing certificate for, so make sure it's the publisher you expected.

It works with PowerShell files, Office files with macros, `.exe`, `.dll`, `.ocx` and `.msi` files. For anything else, add the `.p7s` file that came with it:

```bash
brig verify --ca-file root.pem --signature app.tar.gz.p7s app.tar.gz
```

## Check whether the certificate was revoked

Download the list from the authority that issued the signing certificate. In Windows, its address is in the certificate's details, under **CRL Distribution Points**. Then add it:

```bash
brig verify --ca-file root.pem --crl-file issuing-ca.crl Get-Report.ps1
```

- **If the certificate is on the list, the file is refused,** whenever it was signed. Windows can be less strict: it may accept a file with a timestamp from before the certificate was revoked.
- **If the list is too old, or from another authority, the file is refused too,** because nobody can say. It's the same if the certificate had ended before the list was made, because authorities take those off. No list can answer it then, so ask your authority.
- Use `--crl-file` again for each list, such as the root's. It can be `.crl` or PEM.

## Check old files

A signature stops passing when its certificate ends, unless you also check its timestamp. Add the timestamp service's root certificate:

```bash
brig verify --ca-file root.pem --tsa-ca-file timestamp-root.pem Get-Report.ps1
```

With `--tsa-ca-file`, a file without a good timestamp fails. If your organisation uses [more than one timestamp service](timestamps.md#check-old-files), put the root certificate of each in that file, one after the other.

## Use it in a script

The command ends with `0` if the file passed, and `1` if it didn't. Add `--json` for an answer that's easy to read from a program.

## What it can't tell you

- **Whether the certificate was revoked,** unless you add `--crl-file`.
- **Whether the file is safe.** It says who signed the file and that it hasn't changed since.
- **Whether Windows will run it.** That depends on which publishers each computer trusts.
- **Anything about the rest of an Office file.** Only the macros are signed. Anyone can change the cells or text.
- **Whether something is hidden in an installer's unused space.** Windows doesn't cover that part either. It does refuse an installer with something added to its end.

It's stricter than Windows about unusual files. If it refuses a file from another publisher, check it on Windows before you decide it's bad.

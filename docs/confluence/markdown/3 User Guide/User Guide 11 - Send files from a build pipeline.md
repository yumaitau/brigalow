# User Guide 11 - Send files from a build pipeline

A pipeline can upload files, check the result and download signed copies. It goes through the same checks, and anything risky still waits for a person.

## 11.1 Before you start

Ask your administrator for:

- an API token, or a short-lived identity from your build system
- your organisation’s ID and your project’s ID

Keep a token in your build system’s secret store. It works like a password, and it lasts up to 30 days.

The commands use these names:

| Name                | What it is                            |
|---------------------|---------------------------------------|
| `BRIGALOW_TOKEN`    | The API token                         |
| `ORG` and `PROJECT` | The two IDs                           |
| `ID`                | The `id` in the answer to your upload |

## 11.2 Upload, wait and download

``` bash
B=https://brigalow.example

# Upload. The answer includes an id
curl --fail --data-binary @Get-Report.ps1 \
  -H "Authorization: Bearer $BRIGALOW_TOKEN" \
  "$B/v1/orgs/$ORG/projects/$PROJECT/scripts?name=Get-Report.ps1&reference=CHG0031337"

# Check on it
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" "$B/v1/orgs/$ORG/scripts/$ID"

# Download the signed copy
curl --fail -H "Authorization: Bearer $BRIGALOW_TOKEN" \
  "$B/v1/orgs/$ORG/scripts/$ID/signed" -o Get-Report.ps1
```

| Answer | What it means |
|----|----|
| 401 | The token is wrong, has expired or has been turned off |
| 403 | The token isn’t allowed to do this |
| 404 | There’s no such file, or this token can’t see it |
| 409 on the signed copy | It isn’t signed, or its key has been turned off |
| 422 | The file wasn’t accepted. The answer says why. To see it, use `--fail-with-body` instead of `--fail` |
| 429 | Too many requests. Wait a minute and try again |

Office files, programs and installers go to the same address. They always wait for a reviewer, so a pipeline can’t get one signed by itself.

For a program or installer, also say where it came from, or Brigalow refuses it. Add it to the end of the upload address, with any spaces and symbols URL-encoded:

```text
&origin=https://builds.example/482
```

For a file bigger than 50 MB, a build system can send only its fingerprint, through Brigalow’s PKCS#11 module. The checks in these guides don’t run then, so ask your administrator first.

Check the status every 15 seconds or so, until it’s one of the results below. A file that needs review can wait for days, so give the pipeline a time limit.

| `status` | What the pipeline should do |
|----|----|
| `scanning`, `signing`, `gating` | Wait |
| `awaiting_approval` | Tell someone it needs a reviewer, then wait or stop |
| `signed` | Download it |
| `blocked`, `rejected`, `expired`, `failed` | Stop, and show a link to the file’s page |

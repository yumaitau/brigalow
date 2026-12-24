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
| 202 | The upload was accepted. The answer has the `id`, and any `warnings` |
| 401 | The token is wrong, has expired or has been turned off |
| 403 | The token isn’t allowed to do this |
| 404 | There’s no such file, or this token can’t see it |
| 409 on the signed copy | It isn’t signed, or its key has been turned off |
| 422 | The file wasn’t accepted. The answer says why. To see it, use `--fail-with-body` instead of `--fail` |
| 429 | Too many requests. Wait a minute and try again |

## 11.3 Wait for the result

Check the status every 15 seconds or so, until it’s one of the results below. A file that needs review can wait for days, so give the pipeline a time limit.

| `status` | What the pipeline should do |
|----|----|
| `scanning`, `signing`, `gating` | Wait |
| `awaiting_approval` | Tell someone it needs a reviewer, then wait or stop |
| `signed` | Download it |
| `blocked`, `rejected`, `expired`, `failed` | Stop, and show a link to the file’s page |

## 11.4 If the answer has a warning

The answer to an upload always has a list called `warnings`. It’s usually empty. A warning doesn’t stop the file being signed, so show its `message` in the pipeline’s log and carry on.

``` json
{
  "id": "0b0f7c1e-5d0a-4c57-9f0e-2f6a4c1d8e11",
  "warnings": [
    { "code": "unix-line-endings", "message": "This script has Mac or Linux line endings. ..." }
  ]
}
```

| `code` | What it means |
|----|----|
| `unix-line-endings` | The script has Mac or Linux line endings. If someone later saves the signed copy in Notepad or Visual Studio Code, Windows can refuse to run it. Guide 2 explains why |

This is common when a pipeline runs on Linux, because Git often gives it scripts that way. To fix it, add these lines to `.gitattributes` in the repository that holds your originals:

```text
*.ps1 text=auto eol=crlf
*.psm1 text=auto eol=crlf
*.psd1 text=auto eol=crlf
```

**Keep `text=auto`.** Plain `text` damages scripts saved as UTF-16. These lines are for originals only. Signed copies need different ones, which are in guide 6.

## 11.5 Office files, programs and installers

Office files, programs and installers go to the same address. They always wait for a reviewer, so a pipeline can’t get one signed by itself.

For a program or installer, also say where it came from, or Brigalow refuses it. Add it to the end of the upload address, with any spaces and symbols URL-encoded:

```text
&origin=https://builds.example/482
```

For a file bigger than 50 MB, a build system can send only its fingerprint, through Brigalow’s PKCS#11 module. The checks in these guides don’t run then, so ask your administrator first.

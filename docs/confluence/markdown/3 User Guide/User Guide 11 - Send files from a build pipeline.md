# User Guide 11 - Send files from a build pipeline

A pipeline can upload files, check the result and download signed copies. It goes through the same checks, and anything risky still waits for a person.

## 11.1 Before you start

Ask your administrator for:

- your organisation’s ID and your project’s ID
- a way for the pipeline to sign in: a **short-lived identity** or an **API token**

A short-lived identity is better, because there’s no password to keep. We’ve tested it with GitHub Actions and GitLab, and there are whole pipelines to copy below. A token works with any build system. Keep it in your build system’s secret store, because it works like a password. It lasts up to 30 days.

The commands use these names:

| Name                | What it is                            |
|---------------------|---------------------------------------|
| `BRIGALOW_TOKEN`    | The API token                         |
| `ORG` and `PROJECT` | The two IDs                           |
| `ID`                | The `id` in the answer to your upload |

## 11.2 With an API token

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
| 401 | The token or identity is wrong, has expired or isn’t trusted. Your administrator can usually see why in the audit log |
| 403 | The token isn’t allowed to do this |
| 404 | There’s no such file, or this token can’t see it |
| 409 on the signed copy | It isn’t signed, or its key has been turned off |
| 422 | The file wasn’t accepted. The answer says why. To see it, use `--fail-with-body` instead of `--fail` |
| 429 | You already have a lot waiting, or sent too many requests. Wait a minute and send it again |

## 11.3 With GitHub Actions and no token

Your administrator has to tell Brigalow which repository, branch and workflow file to trust. Then the pipeline asks GitHub to prove which one it is:

``` yaml
name: Sign scripts
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write
jobs:
  sign:
    runs-on: [your-runner]
    timeout-minutes: 15
    env:
      B: https://brigalow.example
      ORG: <organisation ID>
      PROJECT: <project ID>
      FILE: Get-Report.ps1
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - name: Sign
        shell: bash
        run: |
          # A new identity for each request, because each lasts a few minutes
          identity() {
            curl --fail --silent --show-error \
              -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
              "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=brigalow:$ORG" | jq -er .value
          }

          curl --fail-with-body --silent --show-error --data-binary @"$FILE" \
            -H "Authorization: Bearer $(identity)" -o upload.json \
            "$B/v1/orgs/$ORG/projects/$PROJECT/scripts?name=$FILE" \
            || { cat upload.json; exit 1; }
          jq -r '.warnings[] | "::warning::\(.message)"' upload.json
          ID=$(jq -er .id upload.json)

          for try in $(seq 40); do
            STATUS=$(curl --fail --silent --show-error \
              -H "Authorization: Bearer $(identity)" \
              "$B/v1/orgs/$ORG/scripts/$ID" | jq -er .status)
            echo "$FILE: $STATUS"
            case $STATUS in scanning|signing|gating) sleep 15 ;; *) break ;; esac
          done
          [ "$STATUS" = signed ] || {
            echo "Not signed yet. See $B/orgs/$ORG/scripts/$ID"; exit 1; }

          mkdir -p signed
          curl --fail --silent --show-error -o "signed/$FILE" \
            -H "Authorization: Bearer $(identity)" \
            "$B/v1/orgs/$ORG/scripts/$ID/signed"
```

- **`id-token: write` is needed.** Without it, GitHub won’t give the job an identity.
- **The runner has to be able to reach Brigalow.** If yours is private, run GitHub’s runner on your own network. Never leave one connected to a public repository, because other people may be able to run their code on it.
- **If the answer is 401,** ask your administrator to look in the audit log. It usually says what didn’t match.

## 11.4 With GitLab and no token

Your administrator has to tell Brigalow which project and branch to trust. Put this in `.gitlab-ci.yml`. The runner needs `curl` and `jq`:

``` yaml
sign:
  stage: build
  timeout: 15 minutes
  rules:
    - if: $CI_PIPELINE_SOURCE == "push" && $CI_COMMIT_REF_PROTECTED == "true"
  id_tokens:
    BRIGALOW_TOKEN:
      aud: brigalow:$BRIGALOW_ORG
  variables:
    BRIGALOW_SERVER: https://brigalow.example
    BRIGALOW_ORG: <organisation ID>
    BRIGALOW_PROJECT: <project ID>
    FILE: Get-Report.ps1
  script:
    - |
      ask() {
        printf 'header = "Authorization: Bearer %s"\n' "$BRIGALOW_TOKEN" |
          curl --config - --fail-with-body --silent --show-error "$@"
      }
      SCRIPTS="$BRIGALOW_SERVER/v1/orgs/$BRIGALOW_ORG/scripts"
      ask --data-binary @"$FILE" -o upload.json \
        "$BRIGALOW_SERVER/v1/orgs/$BRIGALOW_ORG/projects/$BRIGALOW_PROJECT/scripts?name=$FILE" \
        || { cat upload.json; exit 1; }
      jq -r '.warnings[] | "Warning: \(.message)"' upload.json
      ID=$(jq -er .id upload.json)

      for try in $(seq 40); do
        STATUS=$(ask "$SCRIPTS/$ID" | jq -er .status)
        echo "$FILE: $STATUS"
        case $STATUS in scanning|signing|gating) sleep 15 ;; *) break ;; esac
      done
      [ "$STATUS" = signed ] || {
        echo "Not signed yet. See $BRIGALOW_SERVER/orgs/$BRIGALOW_ORG/scripts/$ID"; exit 1; }

      mkdir -p signed
      ask -o "signed/$FILE" "$SCRIPTS/$ID/signed"
  artifacts:
    paths: [signed/]
```

- **Keep `timeout` at an hour or less.** GitLab’s identity lasts as long as the job is allowed to run, and Brigalow refuses one that lasts more than an hour.
- **It only works on the branch your administrator chose.** Merge requests and other branches are refused.

![The job in GitLab](images/gitlab-job.png)

*Figure 1. The job in GitLab*

## 11.5 With Azure DevOps and no token

**We haven’t tried this with a real Azure DevOps organisation yet,** so start with one harmless script. Your administrator has to tell Brigalow which pipeline and branch to trust. Put this in `azure-pipelines.yml`. The agent needs `bash`, `curl` and `jq`:

``` yaml
trigger: [main]
pool: <your pool>
variables:
  B: https://brigalow.example
  ORG: <organisation ID>
  PROJECT: <project ID>
  FILE: Get-Report.ps1
steps:
  - bash: |
      set -euo pipefail
      # A new identity for each request, because each lasts a few minutes
      identity() {
        curl --fail --silent --show-error --request POST --data "" \
          -H "Authorization: Bearer $SYSTEM_ACCESSTOKEN" -H "Content-Type: application/json" \
          "$SYSTEM_OIDCREQUESTURI?api-version=7.1" | jq -er .oidcToken
      }
      ask() { curl --fail-with-body --silent --show-error -H "Authorization: Bearer $(identity)" "$@"; }

      ask --data-binary @"$FILE" -o upload.json \
        "$B/v1/orgs/$ORG/projects/$PROJECT/scripts?name=$FILE" || { cat upload.json; exit 1; }
      jq -r '.warnings[] | "##vso[task.logissue type=warning]\(.message)"' upload.json
      ID=$(jq -er .id upload.json)

      for try in $(seq 40); do
        STATUS=$(ask "$B/v1/orgs/$ORG/scripts/$ID" | jq -er .status)
        echo "$FILE: $STATUS"
        case $STATUS in scanning|signing|gating) sleep 15 ;; *) break ;; esac
      done
      [ "$STATUS" = signed ] || {
        echo "Not signed yet. See $B/orgs/$ORG/scripts/$ID"; exit 1; }

      mkdir -p signed
      ask -o "signed/$FILE" "$B/v1/orgs/$ORG/scripts/$ID/signed"
    displayName: Sign
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  - publish: signed
    artifact: signed
```

You don’t need a service connection. If Azure DevOps answers 401 to its own request, `SYSTEM_ACCESSTOKEN` is missing from the step’s `env`.

## 11.6 Wait for the result

Check the status every 15 seconds or so, until it’s one of the results below. A file that needs review can wait for days, so give the pipeline a time limit.

| `status` | What the pipeline should do |
|----|----|
| `scanning`, `signing`, `gating` | Wait |
| `awaiting_approval` | Tell someone it needs a reviewer, then wait or stop |
| `signed` | Download it |
| `blocked`, `rejected`, `expired`, `failed` | Stop, and show a link to the file’s page |

## 11.7 If the answer has a warning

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

## 11.8 Office files, programs and installers

Office files, programs and installers go to the same address. They always wait for a reviewer, so a pipeline can’t get one signed by itself.

For a program or installer, also say where it came from, or Brigalow refuses it. Add it to the end of the upload address, with any spaces and symbols URL-encoded:

```text
&origin=https://builds.example/482
```

For a file bigger than 50 MB, a build system can send only its fingerprint, through Brigalow’s PKCS#11 module. The checks in these guides don’t run then, so ask your administrator first.

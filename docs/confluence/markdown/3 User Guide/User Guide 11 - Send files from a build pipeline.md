# User Guide 11 - Send files from a build pipeline

A pipeline can upload files, check the result and download signed copies. It goes through the same checks, and anything risky still waits for a person.

## 11.1 Before you start

Ask your administrator for:

- your organisation’s ID and your project’s ID
- a way for the pipeline to sign in: a **short-lived identity** or an **API token**

A short-lived identity is better, because there’s no password to keep. We’ve tested it with GitHub, GitLab and Azure DevOps, and there are whole pipelines to copy below. A token works with any build system. Keep it in your build system’s secret store, because it works like a password. It lasts up to 30 days, and stops sooner if an administrator turns it off or blocks the person who made it.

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
| 409 on the signed copy | It isn’t signed, it’s been blocked since, or its key has been turned off |
| 422 | The file wasn’t accepted. The answer says why. To see it, use `--fail-with-body` instead of `--fail` |
| 429 | You already have a lot waiting, or sent too many requests. Wait a minute and send it again |

## 11.3 With GitHub and no token

This gets **every** PowerShell and Office file in a repository signed, each time someone changes one. **Help** in Brigalow has the same steps, with your organisation’s details filled in, under **Sign every script from GitHub**.

1.  In your repository, make a folder called `.brigalow`. In that Help guide, choose **Download this script**, and put it in there.
2.  Add a file called `.github/workflows/sign.yml` with this in it. The runner needs PowerShell 7, and has to be able to reach Brigalow:

``` yaml
# Gets everything in this repository signed by Brigalow.
name: Sign scripts
on:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
  id-token: write
jobs:
  sign:
    # Your own runner, because it has to reach Brigalow.
    runs-on: self-hosted
    steps:
      # v7.0.1
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Get everything signed
        shell: pwsh
        run: >-
          ./.brigalow/Send-ForSigning.ps1 -Pipeline
          -Folder "$env:GITHUB_WORKSPACE"
          -SignedFolder "$env:RUNNER_TEMP/signed"
          -Server https://brigalow.example.gov.au
          -Organisation <organisation ID>
          -Project <project ID>
      # v7.0.2
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
        with:
          name: signed
          path: ${{ runner.temp }}/signed
          include-hidden-files: true
          if-no-files-found: error
```

3.  Commit both to that branch. The workflow starts by itself. You can watch it on GitHub, under **Actions**.
4.  The first run stops, because Brigalow doesn’t trust the workflow yet. Its log has a few lines of details. If it says that nothing protects the branch, protect it first and run it again. Then send the details to your administrator. None of them are secret.
5.  Once they’ve added it, choose **Re-run jobs**, then **Re-run failed jobs**. Do the same after a reviewer approves something.

What happens after each change is the same as in the Azure DevOps section below, except that GitHub doesn’t try again by itself.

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

This gets **every** PowerShell and Office file in a repository signed, each time someone changes one. **Help** in Brigalow has the same steps, with your organisation’s details filled in, under **Sign every script from Azure DevOps**.

1.  In your repository, make a folder called `.brigalow`. In that Help guide, choose **Download this script**, and put it in there.
2.  Add a file called `azure-pipelines.yml` with this in it. The agent needs PowerShell 7, and has to be able to reach Brigalow:

``` yaml
trigger:
  - main
schedules:
  - cron: '*/30 * * * *'
    displayName: Collect approved files
    branches:
      include:
        - main
pool: <your pool>
steps:
  - checkout: self
    clean: true
  - pwsh: >-
      ./.brigalow/Send-ForSigning.ps1 -Pipeline
      -Folder "$(Build.SourcesDirectory)"
      -SignedFolder "$(Build.ArtifactStagingDirectory)/signed"
      -Server https://brigalow.example.gov.au
      -Organisation <organisation ID>
      -Project <project ID>
    displayName: Get everything signed
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  - publish: $(Build.ArtifactStagingDirectory)/signed
    artifact: signed
```

3.  In Azure DevOps, open **Pipelines** and choose **New pipeline**. Choose **Azure Repos Git**, your repository, then **Existing Azure Pipelines YAML file**. Choose **Run**.
4.  The first run stops, because Brigalow doesn’t trust the pipeline yet. Its log has a few lines of details. Send those to your administrator. None of them are secret.
5.  Once they’ve added it, run the pipeline again.

After that:

| Files | What the pipeline does |
|----|----|
| Haven’t changed since they were signed | Collects the copy Brigalow signed before. Nobody approves it again |
| New or changed, and harmless | Gets them signed, in about a minute |
| New or changed, and could be risky | Fails, and lists the lines a reviewer has to read. It tries again every half hour, and passes once they’ve approved it |
| Blocked or rejected | Fails, and says why, on the line itself |

When everything’s signed, the copies are in an artifact called **signed**. Deploy those, not the files in the repository. If the pipeline fails, there’s no artifact, so nothing unsigned goes out by accident.

- **It stops trying once a build passes,** until something changes. If you can’t wait half an hour, run it yourself.
- **To pass while files are waiting** for a reviewer, or for a service that Brigalow can’t reach, add `-AllowWaiting` after `-Pipeline`. Those files are left out of the artifact, and the run shows a warning.
- **If it says that Brigalow can’t reach a service,** nothing is wrong with your files. Approvals still count. Run the build again later, and it collects what was signed in the meantime.
- **To leave files out on purpose,** such as another company’s scripts, add `-Exclude 'vendor/*'`. Every other PowerShell and Office file has to be signed, or the pipeline fails.
- **Azure DevOps Server,** the one you run yourself, can’t prove which pipeline is running. Ask your administrator for an API token, and keep it in a secret variable called `BRIGALOW_TOKEN`. Then put `BRIGALOW_TOKEN: $(BRIGALOW_TOKEN)` under `env`, in place of the line above.

You don’t need a service connection.

**Who can open the links in the log:** administrators, and the project’s reviewers and auditors. The build sent those files, not you, so if you only upload, Brigalow says **Page not found**. You don’t need the page. The build’s log and its summary name every file that isn’t signed, with the line and how to fix it, and a reviewer’s reason if they said no.

**To see what’s left of a big move,** look at the summary of the latest build. It counts the files in each state and lists every one that isn’t signed. Files that haven’t changed keep their result, so fixing one doesn’t send the others to a reviewer again.

## 11.6 Wait for the result

Check the status every 15 seconds or so, until it’s one of the results below. A file that needs review can wait for days, so give the pipeline a time limit.

| `status` | What the pipeline should do |
|----|----|
| `scanning`, `signing`, `gating` | Wait |
| `awaiting_approval` | Tell someone it needs a reviewer, then wait or stop |
| `signed` | Download it |
| `blocked`, `rejected`, `expired` | Stop, and show a link to the file’s page. `rejected` means a person said no |
| `failed` | Stop, and show `failure`, a short code for what went wrong, such as `key_off` when its signing key, or the key for its build record, has been turned off, `certificate_expired`, or `timestamp_unavailable`. Send the file again once that’s fixed. If it’s `record_changed`, tell your administrator straight away |

**If you go back to an earlier version,** and send it again after a newer one was signed, a reviewer has to approve it. So keep the signed files with each release, and deploy those. `Send-ForSigning.ps1` collects the earlier signed copies by itself.

**If an upload gets status 422 with `"code": "daily_limit"`,** you’ve sent as much as one person or build can in 24 hours. Nothing is wrong with the file. Stop, and send it again the next day. Status 429 is different: it means you have too many files being checked, so wait a minute and try again.

**With `"code": "not_set_up"`,** also status 422, your project can’t sign that kind of file yet, because its key or its policies aren’t there. Nothing is wrong with the file, and Brigalow didn’t keep it. The answer’s `error` says who has to do what. Send it again after that. `Send-ForSigning.ps1` shows the same message and sends the file at its next run.

## 11.7 If the answer has a warning

The answer to an upload always has a list called `warnings`. It’s usually empty. A warning doesn’t stop the file being signed, so show its `message` in the pipeline’s log and carry on.

``` json
{
  "id": "0b0f7c1e-5d0a-4c57-9f0e-2f6a4c1d8e11",
  "warnings": [
    { "code": "unix-line-endings", "message": "This script has Mac or Linux line endings. ..." }
  ],
  "build": null
}
```

`build` is what the build system said about this build, such as its `repository`, `ref`, `commit` and `run`. It’s also in the answer about a file’s status. It’s always `null` for a person and for an API token, even if they typed a commit somewhere.

| `code` | What it means |
|----|----|
| `unix-line-endings` | The script has Mac or Linux line endings. If someone later saves the signed copy in Notepad or Visual Studio Code, Windows can refuse to run it. Guide 2 explains why |

This is common when a pipeline runs on Linux, because Git often gives it scripts that way. To fix it, add these lines to `.gitattributes` in the repository that holds your originals:

```text
*.ps1 text=auto eol=crlf
*.psm1 text=auto eol=crlf
*.psd1 text=auto eol=crlf
*.ps1xml text=auto eol=crlf
```

**Keep `text=auto`.** Plain `text` damages scripts saved as UTF-16. These lines are for originals only. Signed copies need different ones, which are in guide 6.

## 11.8 Find what one build signed

Each run of `Send-ForSigning.ps1` in a pipeline sends one folder, named after its repository and build, such as *tools, build 20261230.1*.

- **From the build:** its log has a link to its folder.
- **From Brigalow:** open **Folders** and choose it. The page lists every file, with what happened to each.
- **From a file:** open its page and look at **Where it came from**. It has the repository, the branch, the commit and the run.
- **From the list:** open **Signed files** and search for the file’s name or fingerprint, or for the build. Each file says which build it came from, and so does the column **Folder or build** in the spreadsheet.

**Two pipelines in one repository can have the same build number,** because Azure DevOps counts for each pipeline by itself. **Sent by** on the folder’s page says which pipeline it was.

**To see which runs collected a copy,** an administrator or auditor can choose **See who downloaded it** on the file’s page. It gives the number of each run, which is also in that run’s web address in Azure DevOps and GitHub. If nothing has changed since the last build, a run collects the copies it already had signed and sends nothing. So only this page and the audit log show that the run has them. Both have its ticket number too, if it used `-Ticket` with `Send-ForSigning.ps1` from version 1.90 or later. With an older copy of that script, look for the ticket in the run itself.

![Two runs that collected the same signed copy](images/downloads-build.png)

*Figure 2. Two runs that collected the same signed copy*

**If the same script is in two builds,** it’s signed once for each. The original has the same fingerprint both times, and the signed copies don’t.

**If a run is started again,** it goes on with the folder it already has. Files that are signed aren’t sent again.

## 11.9 Office files, programs and installers

Office files, programs and installers go to the same address. They always wait for a reviewer, so a pipeline can’t get one signed by itself.

For a program or installer, also say where it came from, or Brigalow refuses it. Add it to the end of the upload address, with any spaces and symbols URL-encoded:

```text
&origin=https://builds.example/482
```

For a file bigger than 50 MB, a build system can send only its fingerprint, through Brigalow’s PKCS#11 module. The checks in these guides don’t run then, so ask your administrator first.

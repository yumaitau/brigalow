# User Guide 2 - Get a script signed

## 2.1 Who this is for

Anyone with the **Submitter** role.

![Getting a script signed](images/guide-sign.png)

*Figure 1. Getting a script signed*

## 2.2 Before you start

- **Finish the script.** Changing it after it’s signed breaks the signature.
- **Take out any passwords.** Reviewers, auditors and administrators can read what you upload.
- **Check the file type.** This guide is for `.ps1`, `.psm1` and `.psd1`. For Word, Excel and PowerPoint files, use guide 7. For programs and installers, use guide 9.
- **Check how it’s saved.** If it has letters outside plain English, such as é, save it as *UTF-8 with BOM*. Guide 4 shows how.
- **Use Windows line endings.** In Visual Studio Code, if it says **LF** at the bottom right, choose it, then **CRLF**. Save it either way. If you don’t, opening and saving the signed copy later can break its signature.

## 2.3 Upload your script

1.  Choose **Scripts** in the menu.

    ![The Scripts page](images/scripts.png)

    *Figure 2. The Scripts page*

2.  Drag your files onto the box, or choose them.

3.  If you see **Where did it come from?**, leave it empty. It’s only for programs and installers.

4.  If your team uses tickets, type the number in **Ticket or change number (optional)**. People can search for it later.

5.  Choose **Check and sign**.

| Limit                              | Amount |
|------------------------------------|--------|
| Files in one upload                | 20     |
| Size of each script or Office file | 20 MB  |
| Size of each program or installer  | 50 MB  |
| Size of one upload                 | 100 MB |
| Your files being checked at once   | 50     |

**Got more than 20?** Guide 12 shows how to send a whole folder.

If a file isn’t accepted, the page says which one and what to fix. The others carry on.

![One script is being checked, and two files weren’t accepted. This site takes only scripts](images/scripts-errors.png)

*Figure 3. One script is being checked, and two files weren’t accepted. This site takes only scripts*

## 2.4 With GitLab and no token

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

*Figure 4. The job in GitLab*

## 2.5 With Azure DevOps and no token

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

## 2.6 Wait for the result

The checks usually take a few minutes. The page updates by itself, so you can close it and come back later.

![A script while it’s being checked](images/checking.png)

*Figure 5. A script while it’s being checked*

The four steps across the page show where it’s up to: **Uploaded**, **Checked**, **Reviewed** and **Signed**. A harmless script skips the review.

## 2.7 If it says saving the signed copy could stop it running

Your script has Mac or Linux line endings, the hidden marks at the end of each line. It can still be signed, and the signed copy works. But if someone opens the signed copy in Notepad or Visual Studio Code and saves it, Windows can refuse to run it, even if they changed nothing.

![A script with Mac or Linux line endings](images/line-endings.png)

*Figure 6. A script with Mac or Linux line endings*

You can leave it as it is, if nobody will save the signed copy. To fix it:

1.  Open your original in Visual Studio Code.
2.  If it says **LF** at the bottom right, choose it, then **CRLF**.
3.  Save it, even if it already said **CRLF**. That fixes any lines that were different.
4.  Upload it again, and use the new signed copy.

If you upload several scripts at once, the **Scripts** page names the ones this applies to.

## 2.8 Use the signed copy

![A signed script, ready to download](images/signed.png)

*Figure 7. A signed script, ready to download*

1.  When the status is **Signed**, choose **Download signed script**.

2.  If Microsoft Edge says it “could harm your device”, check the name, then choose **Keep**. Edge says this about every script, signed or not.

    ![Edge asks before it keeps a script](images/downloads-and-changes-edge-keep-script.png)

    *Figure 8. Edge asks before it keeps a script*

3.  Share and run only the downloaded copy.

4.  Keep your original somewhere separate. You’ll need it to make changes.

> **Warning:** If the page says **Download it before**, Brigalow deletes its copy after that date. Yours keeps working.
>
> Never edit the signed copy, or save it from an editor. Even one extra space breaks the signature. Change your original and upload it again.

If you’ve lost your original, open the script’s page and choose **Download the original**. It’s saved with `.txt` on the end so it can’t run by accident. Take that off the name before you use it.

## 2.9 What’s recorded

The audit log keeps your name, the script’s name, the ticket number, the result and each download. Brigalow also keeps the script itself, so reviewers and auditors can see exactly what was signed.

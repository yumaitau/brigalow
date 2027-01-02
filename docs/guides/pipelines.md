# Let a build pipeline sign in without a password

A pipeline can send files to Brigalow and download the signed copies. There are two ways for it to sign in:

| | Short-lived identity | API token |
| --- | --- | --- |
| What it is | Proof from the build system of which pipeline is running | A password for the pipeline |
| Where it's kept | Nowhere. The pipeline asks for a new one each time | In the build system's secret store |
| How long it lasts | Minutes. On GitLab, as long as the job may run | Up to 30 days |
| Who sets it up | Whoever runs the Brigalow server | An administrator |
| Tested with | GitHub Actions, [GitLab 19.7](../proof/gitlab/README.md) and [Azure DevOps](../proof/azure-devops/README.md) | Any build system that can use `curl` |

**Use a short-lived identity if you can.** There's nothing to steal, renew or forget about.

Either way, the pipeline can only upload, see its own files and download them once they're signed. It can never approve anything, and risky files still wait for a person.

## Before you trust any pipeline: protect its branch

**Anyone who can change the branch can send files as its pipeline.** A developer who's also an approver could then approve their own script, because Brigalow only knows which build sent it. Brigalow can't see how your branches are set up. GitHub and GitLab tell it whether there's any protection, and not what it is. Azure DevOps tells it nothing. So check this yourself, before the first build is trusted. `deploy.py --pipelines` names every branch it trusts, and **Users** in Brigalow lists them for administrators.

| | Where | What to choose |
| --- | --- | --- |
| Azure DevOps | **Repos**, **Branches**, the three dots beside the branch, **Branch policies** | Turn on **Require a minimum number of reviewers**, with at least 1. Leave **Allow requestors to approve their own changes** off, and turn on **Prohibit the most recent pusher from approving their own changes**. Under **When new changes are pushed**, choose **Reset all code reviewer votes**, or somebody could get a harmless change approved and then add to it. Then look at the branch's security: nobody should have **Bypass policies when pushing** or **Bypass policies when completing pull requests** |
| GitHub | The repository's **Settings**, **Rules**, **Rulesets** | A rule for the branch that needs a pull request, at least 1 approval, and **Require approval of the most recent reviewable push**. Turn on **Dismiss stale pull request approvals when new commits are pushed** too. Leave the bypass list empty |
| GitLab | **Settings**, **Repository** for the branch, and **Merge requests** for approvals | Protect the branch, let nobody push to it directly, and need an approval from someone other than the author. Some of GitLab's plans don't have approvals |

**Then try it.** Have a developer change one line on that branch without anyone's approval. It should be refused. Then have them get one approved, and push another line before it's merged. It should need approving again. Keep a picture of the settings with your change record, and look at them again when you review who has access (SOP 5).

## Trust a GitHub pipeline

GitHub signs identities for everyone who uses it, so Brigalow has to know exactly which pipeline is yours.

1. Find your repository's permanent number. It stops someone else using the name if the repository is ever deleted:

   ```bash
   gh api repos/example-org/scripts --jq .id
   ```

2. Find the ID of your **automatic** policy. In a [working session](azure-setup.md), signed in to Brigalow:

   ```bash
   api "$B/v1/orgs/$ORG/projects/$PROJECT/policies/scripts-auto" | jq -r .id
   ```

3. Save this as `pipelines.json` in your private folder, with your own values:

   ```json
   [
     {
       "name": "github",
       "issuer": "https://token.actions.githubusercontent.com",
       "jwks_url": "https://token.actions.githubusercontent.com/.well-known/jwks",
       "policy": "<automatic policy ID>",
       "trust": [
         {
           "repository": "example-org/scripts",
           "repository_id": "123456789",
           "ref": "refs/heads/main",
           "workflow_ref": "example-org/scripts/.github/workflows/sign.yml@refs/heads/main",
           "ref_protected": "true"
         }
       ]
     }
   ]
   ```

   All five lines under `trust` are needed, and each has to match exactly. For another pipeline, add another block to `trust`.

   **`ref_protected`** means that GitHub has to say the branch or tag is protected. If somebody takes all its protection away, its builds are refused from then on. Put it on the branch first, as in the section above.

4. Add `--pipelines "$W/pipelines.json"` to `$W/app-command`, then run it. Leave it there. A later run without it stops and changes nothing.

If you ever change your signing policies, change `policy` in this file too.

### If a team has a project of its own

Everything above sends to your first project. If your site has others ([how to add one](../documents/source/azure/01-guide.md#let-more-teams-upload)), a team's pipelines go under `projects`, in the same build system's entry:

```json
[
  {
    "name": "github",
    "issuer": "https://token.actions.githubusercontent.com",
    "jwks_url": "https://token.actions.githubusercontent.com/.well-known/jwks",
    "policy": "<the first project's automatic policy ID>",
    "trust": [ … ],
    "projects": [
      {
        "project": "22222222-2222-4222-8222-222222222222",
        "policy": "<that project's automatic policy ID>",
        "trust": [ … ]
      }
    ]
  }
]
```

- `trust` has the same lines as above, for GitHub, GitLab and Azure DevOps.
- **Rules you have already stay as they are,** and go on sending to the first project.
- If only teams use this build system, leave out the first `policy` and `trust`.
- To find a team's policy ID, use its project's ID in place of `$PROJECT` in step 2.
- In the pipeline, give `Send-ForSigning.ps1` the team's project ID with `-Project`.
- **Each pipeline sends to one project.** The tool stops if a rule could match a pipeline in two of them, and if the project isn't in your `--projects` file. Take a team's entry out here before you take its project out.

With Docker or Kubernetes, each rule under `workloads` in `identity.json` already has its own `project` and `policy`.

### What GitHub's word for it is worth

GitHub's documentation says that `ref_protected` is true if "branch protections or rulesets are configured for the ref that triggered the workflow run". That's from its [list of variables](https://docs.github.com/en/actions/reference/workflows-and-actions/variables), under `GITHUB_REF_PROTECTED`. The identity has a claim with the same name. GitHub lists it among [the ones it supports](https://token.actions.githubusercontent.com/.well-known/openid-configuration), and doesn't explain it on its [page about identities](https://docs.github.com/en/actions/reference/security/oidc). We looked on 1 January 2027, and haven't tried each kind of protection ourselves.

| | What GitHub says |
| --- | --- |
| A branch with a protection rule | Protected |
| A branch with a ruleset | Protected on GitHub.com. On your own GitHub Enterprise Server, not known: its documentation leaves rulesets out |
| A tag | The sentence covers tags too, because a ref can be a tag. Nothing says more than that, so try yours |
| A pull request | Not known. It doesn't matter here, because `ref` has to name a branch or a tag |

**It only says that there's some protection.** It doesn't say which rules there are, whether they need a second person, who can get around them or switch them off, or since when. A rule that only stops people from deleting the branch may count. So you still have to look at the settings yourself, as in the first section of this guide.

Azure DevOps doesn't send anything like it, so there Brigalow can't tell at all.

### If a branch isn't protected, and you've decided that's all right

A small repository with one person in it may have no protection, and some GitHub plans don't offer it for private repositories. If your organisation accepts that, use this line **in place of** `ref_protected`:

```json
"allow_unprotected_branch": "true"
```

It means that anybody who can push to that branch can send files as its build. Write down who decided it, and why. `deploy.py` names the branch every time it runs.

### If you trusted a GitHub pipeline before version 1.121

**It goes on working, and nothing changes by itself.** The next time you run `$W/app-command`, the tool lists each rule that doesn't ask for protection. For each of them:

1. Check that the branch is protected.
2. Add `"ref_protected": "true"` to its block in `pipelines.json`.
3. Run `$W/app-command` again, then run the pipeline once.

If it's refused now, the audit log says why, as below. Protect the branch and run the pipeline again. If its builds can't wait for that, use `allow_unprotected_branch` in place of the line until then. Once a rule has asked for protection, the tool doesn't take it back without one of the two.

A rule you add later has to ask from the start. If you add one in the very first run after the upgrade, the tool can't tell it from your old ones, so look at its list.

If you don't use the Azure tool, add `"ref_protected": "true"` to the rule's `claims` in your identity file. Brigalow doesn't check that for you.

## Trust a GitLab pipeline

It works the same way, with your own GitLab server or gitlab.com. Brigalow has to be able to reach it, to check who signed each identity.

Find your policy's ID as in step 2 above, then add this to `pipelines.json`, with your own values. If it's the only one in the file, put `[` before it and `]` after it:

```json
{
  "name": "gitlab",
  "issuer": "https://gitlab.example.gov.au",
  "jwks_url": "https://gitlab.example.gov.au/oauth/discovery/keys",
  "policy": "<automatic policy ID>",
  "trust": [
    {
      "project_path": "platform/scripts",
      "project_id": "42",
      "ref": "main",
      "ref_type": "branch",
      "ref_protected": "true",
      "pipeline_source": "push"
    }
  ]
}
```

All six lines under `trust` are needed, and each has to match exactly. Every one closes a gap:

- **`project_id`** stops someone else using the name if the project is ever deleted. It's on the project's page, under the three dots.
- **`ref_type`** tells a branch from a tag with the same name.
- **`ref_protected`** stops people who can push, but can't change protected branches.
- **`pipeline_source`** keeps out merge requests, which anyone who can open one could use.

Then follow step 4 above.

## Trust an Azure DevOps pipeline

It's for Azure DevOps Services, not a server you run yourself. Find your policy's ID as in step 2 above, then save this as `pipelines.json` in your private folder. It's a list, so if the file already has a pipeline in it, add only the part between `[` and `]`, with a comma before it:

```json
[{
  "name": "azure-devops",
  "issuer": "https://vstoken.dev.azure.com/<organisation ID>",
  "jwks_url": "https://vstoken.dev.azure.com/.well-known/jwks",
  "policy": "<automatic policy ID>",
  "trust": [
    {
      "org_id": "<organisation ID>",
      "prj_id": "<project ID>",
      "def_id": "12",
      "rpo_id": "<repository ID>",
      "rpo_ref": "refs/heads/main"
    }
  ]
}]
```

**You don't have to look these up.** Run the pipeline once before anyone trusts it. It stops, and its log has all five, with the address for `issuer`. None of them are secret. Check that `rpo_ref` is the branch you mean, and that `def_id` is the number after `definitionId=` in the pipeline's address.

All five lines under `trust` are needed. Brigalow won't start with fewer.

**Azure DevOps has a weakness the others don't.** It gives every identity the same audience, whoever it's for. So any service or build step that's given this pipeline's identity could use it to send files to Brigalow as this pipeline, until it expires a few minutes later. It could never approve anything. To limit that:

- Never send the pipeline's identity to a service you don't trust.
- Limit who can edit the pipeline and push to its branch. The identity doesn't say which YAML file ran.
- Use each pipeline with one Brigalow organisation only.

Then follow step 4 above.

## Set up the pipeline

### On GitHub

This signs **every** PowerShell and Office file in the repository. **Help** in Brigalow has the same workflow with your organisation's details in it, under **Sign every script from GitHub**.

1. Put [`Send-ForSigning.ps1`](../../scripts/windows/Send-ForSigning.ps1) in the repository, in a folder called `.brigalow`.
2. Add this as `.github/workflows/sign.yml`. The runner needs PowerShell 7, and has to be able to reach Brigalow:

```yaml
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
          -Server https://brigalow.example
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

After a reviewer approves something, choose **Re-run jobs**, then **Re-run failed jobs**. The rest works as it does [on Azure DevOps](#on-azure-devops). GitHub's schedules don't stop once a run passes, so this doesn't have one.

### On GitLab

Put this in `.gitlab-ci.yml`. The runner needs `curl` and `jq`:

```yaml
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

**Keep `timeout` at an hour or less.** GitLab's identity lasts as long as the job is allowed to run, and Brigalow refuses one that lasts more than an hour.

### On Azure DevOps

This signs **every** PowerShell and Office file in the repository. **Help** in Brigalow has the same pipeline with your organisation's details in it, under **Sign every script from Azure DevOps**.

1. Put [`Send-ForSigning.ps1`](../../scripts/windows/Send-ForSigning.ps1) in the repository, in a folder called `.brigalow`.
2. Add this as `azure-pipelines.yml`. The agent needs PowerShell 7, and has to be able to reach Brigalow. It doesn't need a service connection:

```yaml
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
      -Server https://brigalow.example
      -Organisation <organisation ID>
      -Project <project ID>
    displayName: Get everything signed
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  - publish: $(Build.ArtifactStagingDirectory)/signed
    artifact: signed
```

- **Files that haven't changed aren't sent again.** Brigalow gives back the copy it signed before, so a person approves each version once. Each time a build collects a copy, Brigalow keeps it for your whole retention period again. If no build collects it in that time, Brigalow deletes it. Then a risky file goes to a reviewer again, who's told it's exactly the one that was approved before.
- **Every PowerShell and Office file has to end up signed, or the run fails.** To leave some out on purpose, such as another company's scripts, add `-Exclude 'vendor/*'`.
- **What it finds is in the run's own list of errors and warnings,** with the file and line. If a script is blocked, the error says how to fix it.
- **It fails while anything is waiting for a reviewer,** so nothing unsigned goes out by accident. The same goes for an approved file that Brigalow can't sign yet, because a service it needs is away: it keeps trying for 24 hours, and the next build collects the file. To pass with a warning instead, add `-AllowWaiting`.
- **It tries again every half hour, until a build passes.** That's what `schedules` is for, so nobody has to start it after an approval. Then it stops until something changes. Don't add `always: true`, or it never stops. Microsoft explains [how schedules work](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/scheduled-triggers?view=azure-devops)

The same script works on GitHub and GitLab, with the same options and the permissions shown above.

**Azure DevOps Server,** the one you run yourself, can't prove which pipeline is running. Put an API token in a secret variable called `BRIGALOW_TOKEN`. Then use `BRIGALOW_TOKEN: $(BRIGALOW_TOKEN)` under `env`, in place of the line above. A new token can't see what an old one sent, so risky files need approving again when you replace it.

### For all of them

Brigalow answers only the networks you list with `--allow`, so the computers GitHub, GitLab and Microsoft lend you can't reach it. Use your own runner or agent, and add the address it connects from to `--allow`. Never leave one connected to a public repository, because other people may be able to run their code on it.

In Brigalow, the pipeline shows up as **example-org/scripts on GitHub**, **platform/scripts on GitLab**, or **Sign scripts in example/tools on Azure DevOps**. The audit log also has its full identity, with the branch.

### Going back to an earlier release

**`Send-ForSigning.ps1` just works.** It asks Brigalow for what this pipeline has had signed before. If the files haven't changed since, it collects the same signed copies again, even with a newer version signed in between. Nobody has to approve anything, so it works at night too. The audit log says which run collected each copy, by its number. It has the run's ticket too, if you use `-Ticket` and have `Send-ForSigning.ps1` from version 1.90 or later.

It's different if Brigalow has deleted its copies, if the files were signed with a key that's been turned off, or if another pipeline sent them. Then they're new uploads. An older version sent after a newer one goes to a reviewer, and the build stops with **needs a reviewer** (exit code 2). It doesn't wait or hang.

**The surest way back is to keep the signed files with each release,** as a build artifact, and deploy those. They don't depend on Brigalow at all.

### More than one job at once

Two jobs that start together can both send the same file, because neither has been answered yet. Nothing goes wrong: each gets a signed copy. A file that needs a reviewer may then be on their list twice. **They only have to approve one.** The next run finds it, and the other closes when its time runs out. To avoid it, sign in one job and let the others use its files.

### Who wrote it, and who approves it

**Brigalow knows which build sent a file, not who wrote it.** So a developer who's also an approver could approve their own script this way. The approval page says that a build sent it, shows the commit, and asks them not to. To make sure of it:

- protect the branch, as in the first section of this guide
- or name reviewers in the policy who can't change that repository.

### What a reviewer sees about the build

Nothing has to be set up. The page of a file that a build sent has **Where it came from**, with what the build system signed:

| | GitHub | GitLab | Azure DevOps |
|---|---|---|---|
| Repository | `repository` | `project_path` | `rpo_uri` |
| Branch or tag | `ref` | `ref` | `rpo_ref` |
| Whether that's protected | `ref_protected` | `ref_protected` | Not known |
| Commit | `sha` | `sha` | `rpo_ver` |
| Environment | `environment`, if the job has one | `environment`, if the job has one | Not known |
| Workflow | `workflow` and `job_workflow_ref` | `ci_config_ref_uri` | The pipeline's name and number |
| Run number | `run_id` | `pipeline_id` | `run_id` |

- **Who sees it:** whoever could open the file's page already. It's also in **Signed files** and its spreadsheet, in the audit log, and under `build` in the API's answers. Emails and notification webhooks don't have the commit. A check before signing gets the build's identity, as it always has.
- **The link to the commit** is made only from these facts. GitHub.com, GitLab, and code kept in Azure DevOps (`dev.azure.com`) have one. A company's own GitHub server, an old `visualstudio.com` address, and code that Azure DevOps builds from somewhere else don't.
- **An API token** says nothing about the build, so there's no such box. Use the build system's identity to get it.
- **It's about the build that sent the file.** A later run with the same file collects the signed copy and sends nothing. **See who downloaded it** has that run's number.

## Signed build records for uploaded files

Brigalow can sign an in-toto / SLSA provenance record (a DSSE JSON file) for every uploaded file that came from a trusted GitHub Actions, GitLab CI or Azure DevOps pipeline. This is off by default. It records the SHA-256 of the signed file, the SHA-256 of the unsigned upload, and the repository, commit, branch or tag, and workflow that the build system signed.

**It can't be turned on for a site on Azure yet.** The deployment tool can't make a key for build records, and Brigalow can't make one in Azure Key Vault itself. It works where Brigalow makes its own keys, such as in an HSM on your own servers.

It doesn't prove that Brigalow watched the build or checked out the source. It proves which build identity Brigalow verified when the file was uploaded.

### Who may set it up and use it

- **Key custodian:** creates and activates an online key with purpose **Build records** (`attestation`) in the same project and key backend as the signing key. No certificate is needed for an attestation key.
- **Organisation or project administrator:** attaches that key when creating an upload policy (`attestation: true`, `attestation_key: "<key UUID>"`). Each attestation key belongs to one policy, so an automatic policy and a review policy each need their own attestation key.
- **Downloaders (submitters, reviewers, auditors and administrators who can open the file):** can download the build record from the file's page or the API while the signed file is downloadable.

### Turn it on

1. Sign in as a key custodian and create an active, online key with purpose **Build records** (`attestation`) in the project, using the same backend as the upload signing key.
2. Sign in as an administrator and create the upload policy with `attestation: true` and `attestation_key` set to that key's UUID (or choose it under **Key for build records** on **Policies**). Decide at the same time who else can use the policy, as below. Policies can't be changed after creation, so use a new policy name and point your project's upload settings (and `pipelines.json` for automatic builds) at it.
3. Run the pipeline with its short-lived OIDC identity. Once the file is signed, **Where it came from** on the file's page notes the attestation key, and **Download build record** appears beside **Download signed ...**.

### Who else can use the policy

A policy for uploads with a key for build records can also take files from people and API tokens. Those files get no build record. You choose when you make the policy:

| On **Policies** | In the API | What happens |
| --- | --- | --- |
| **People and API tokens can use this policy too** is ticked, as it is when you open the form | `"people_and_tokens": true` | Files from builds get a build record. Files from people and API tokens are signed without one |
| Not ticked | Left out, or `false` | Only builds can use it. Files from people and API tokens are refused after the checks, with `attestation_claims_required` |

If people upload to the same project, keep the tick, or their files can't be signed. The setting means nothing without a key for build records, and the API refuses it there.

### Download and verify a build record

A pipeline can check `has_attestation` on `GET /v1/orgs/$ORG/scripts/$ID` and download the record alongside the signed file:

```bash
ask -o "signed/$FILE" "$SCRIPTS/$ID/signed"
if [ "$(ask "$SCRIPTS/$ID" | jq -r .has_attestation)" = true ]; then
  ask -o "signed/$FILE.dsse.json" "$SCRIPTS/$ID/attestation"
fi
```

In the browser, choose **Download build record** on the file's page (`GET /orgs/$ORG/scripts/$ID/attestation`).

To check the build record independently, have an administrator, project administrator, key custodian or auditor fetch and pin the attestation key's public key (`GET /v1/orgs/$ORG/keys/<attestation_key_id>`, or from **Keys** in the browser; scoped build tokens get 404 on key routes). Then use the script in [Brigalow provenance v1](../attestation-v1.md#verifying-a-build-record). You give it the signed file, its record, the public key, and the build system, repository and commit that you expect. It says **Good** only if all of that fits. Don't check the signature alone: that says nothing about the file you have.

### Limits

- **People and API tokens don't get build records.** If the policy lets them use it, Brigalow signs their files as usual, `has_attestation` is `false`, and `/attestation` returns 404.
- **One key per policy.** You can't share one attestation key between two policies.
- **Stopped, disabled or deleted files.** If a file is stopped, named on a threat list, or its signing key or attestation key is turned off in Brigalow, `/attestation` returns 409 and `has_attestation` becomes `false`. Once retention deletes a file, `/attestation` returns 410 Gone and `has_attestation` becomes `false`. In all of these, `GET /v1/orgs/$ORG/requests/$ID` leaves out `attestation` too.
- **An unchanged file keeps its first record.** A later build that sends exactly the same file gets the signed copy that's there already, so the record names the earlier commit.
- **SHA-384 and SHA-512 upload policies work.** The build record's subject is always the SHA-256 of the downloaded signed file, even when Authenticode signs with SHA-384 or SHA-512.

### When something goes wrong

| Symptom | Cause and what to do |
| --- | --- |
| A build's upload fails with `attestation_claims_required` | The build system's OIDC token missed one of the required claims (`iss`, `sub`, repository, commit, or workflow/pipeline name). Check the pipeline's OIDC settings; user-supplied ticket or origin fields are never used instead. |
| A person's or an API token's upload fails with `attestation_claims_required` | The policy is only for builds. Make a new policy with **People and API tokens can use this policy too** ticked, and a new key for build records, and switch uploads to it. |
| Files from builds wait, and the page and `waiting_for` say that the key for build records is off or can't be reached | Somebody turned the key off where it's kept, or that place doesn't answer. **Turn the key on there.** Brigalow tries for up to a day, signs what waits within about ten minutes, and nobody has to approve it again. After a day, the file fails with `build_record_key_unavailable` and has to be sent again. Nothing is signed while it waits. People's files go on as usual. |
| Files from builds fail with `key_off`, while people's are still signed | Somebody disabled or retired the key for build records in Brigalow, and **Policies** says so. **That's final.** Make a new key and a new policy, and switch uploads to it. Files that waited for a reviewer are closed, and the next run sends them again. |
| `/attestation` returns 404 on a signed file | The file was uploaded by a person or an API token, or under a policy without a build-record key. Or version 1.122 signed it: see *Upgrading* below. |
| `/attestation` returns 409 | The file isn't signed yet, was stopped, is on a threat list, or its signing key or attestation key has been turned off. |
| `/attestation` returns 410 | Retention has deleted the file, so neither the signed file nor its build record can be downloaded. |

### Upgrading

Existing policies keep working unchanged, and nothing gets a build record by itself. Previously signed files don't gain one either. The `GET /v1/orgs/{org}/scripts/{id}` response adds `has_attestation` (boolean), which existing clients such as `Send-ForSigning.ps1` ignore safely.

- **An upload policy that already has a key for build records** still refuses people and API tokens, as 1.122 did. To let them in, make a new policy.
- **Records that 1.122 made for uploads aren't offered for download.** They have the hash that was signed, and not the SHA-256 of the file that people download, so nobody can compare them with it. They're still in `GET /v1/orgs/{org}/requests/{id}`, as before. That route leaves a record out, old or new, once the file is stopped or deleted, or one of its keys is turned off in Brigalow. For a record that can be checked, the file has to change, because an unchanged one isn't signed again. A new comment is enough.
- **Don't make a policy that lets people and API tokens in while an old copy of Brigalow is still running** on the same database. That version can't read it, and its pages such as **Policies** and **Approvals** would stop working. To go back to 1.122, you need the copy of the database from before the upgrade (SOP 14).

### Keep the pipeline itself safe

Brigalow checks what a pipeline sends. It can't see what the pipeline does with the signed copies afterwards, or whether someone has changed the pipeline.

- **Protect the pipeline's file and `Send-ForSigning.ps1` like your code.** Anyone who can change either one can leave files out, or send them somewhere else. Keep both on the protected branch, and have a second person approve changes to them.
- **Keep `-Server` in that file,** not in a variable that people can type in when they start a run. The script only uses HTTPS and checks the site's certificate, but whoever chooses the address chooses who gets your scripts.
- **Check signatures where the scripts are used.** That's what stops a changed or unsigned one, whatever happened in the build. *Run a signed script on Windows* in the *User Guide* has the settings.

The script also compares each signed copy with what it sent. If a copy isn't the same script with a signature at the end, it isn't saved, the run stops with an error, and it says *What came back for … isn't the script that was sent*. That shouldn't ever happen with a real Brigalow. If it does:

1. Don't use any copies from that run.
2. Check the address after `-Server`, and who changed it last.
3. If you use an API token, turn it off, because something else may have it now.
4. Tell your security team.

Office files can't be compared this way, because Brigalow rebuilds their macros. Office checks their signatures when they're opened.

## If a file can't be signed

The run's list of errors names each file, says why, and links to its page. One file that's refused doesn't stop the others being checked and signed, but the run fails so that nothing goes out half signed. If you cancel a run, start it again: nothing is sent twice.

| It says | What to do |
| --- | --- |
| Two files have names that Windows can't tell apart | Rename one of them in the repository. Nothing was sent |
| What was waiting to be signed no longer matched what was uploaded and approved | Tell your administrator straight away. Someone may have changed Brigalow's records. They follow SOP 24 |
| Brigalow didn't accept the token in `BRIGALOW_TOKEN` | Only if you use an API token. It lasts up to 30 days, so it has probably ended. Ask your administrator for a new one, and put it in the same secret variable. Files that were waiting for a reviewer are sent again |
| Something else has been sent in this file's place | Run the build again. If it keeps happening, tell your administrator, because someone else may be using this pipeline's identity. The other file was never saved with your build |
| A reviewer has just approved this | Run the build again to collect it. A build also collects anything approved while it's still running |
| Not signed, with a reason | Fix the file, or leave it out on purpose with `-Exclude` |

## If it's refused

Open **Audit log** in Brigalow and choose **Sign-ins and access**. The entry says which pipeline it was, why it was refused, and its run number on GitHub:

> **example-org/scripts on GitHub** tried to use Brigalow, but was refused
>
> Brigalow doesn't trust its branch or tag (refs/heads/test). Run 20418833907

If the branch isn't protected, and the rule asks for that, it says so:

> The build system says that nothing protects its branch or tag, and Brigalow only trusts it on one that's protected. Run 20418833911


| Answer | What to check |
| --- | --- |
| 401 | Compare every value under `trust` with the pipeline, including the branch. The identity may also have expired, so ask for a new one each time |
| 401, and the run says that nothing protects this branch or tag | Protect it, as in the first section, then run the pipeline again. `Send-ForSigning.ps1` says this from version 1.121 on |
| 401, and the audit log says that the build system **doesn't say** whether it's protected | Your GitHub server doesn't send `ref_protected`. Use `allow_unprotected_branch` in its place, and check the protection yourself |
| 404 | The organisation or project ID is wrong, the rule is for another project, or another pipeline uploaded that file |
| The file ends as **Rejected** straight away | `policy` isn't the ID of that project's automatic policy |
| GitHub says `ACTIONS_ID_TOKEN_REQUEST_URL` isn't set | The job is missing `id-token: write` |
| The audit log says the identity isn't valid yet, or lasts more than an hour | On GitLab, set `timeout` on the job. **If every build gets this,** Brigalow's own clock is more than 30 seconds slow. Check the time service on its server |
| Azure DevOps answers 401 to its own request | `SYSTEM_ACCESSTOKEN` is missing from the step's `env` |

**Not every refusal is in the audit log.** Nobody can clear the log, and anyone on GitHub can get a real identity, so Brigalow limits what it records:

- The same pipeline, refused for the same reason, is recorded once an hour.
- After 50 refusals in an hour, one entry says there were more. They're still refused.
- A made-up token or a forged identity is refused without an entry, because it could be from anyone.

API tokens are covered too. An entry says if a token was turned off, has expired, or was made by someone who's now blocked or no longer an administrator.

## Stop trusting one

Take its block out of `pipelines.json` and run `$W/app-command`. It can't sign in once the new version of the site has started, which takes a minute or two. To stop them all, take `--pipelines` out of the command and add `--turn-off pipelines` this once.

## Other build systems

Any build system works if it can give a job an OpenID Connect identity that:

- is signed with RS256
- is made for `brigalow:<organisation ID>` and nothing else
- lasts an hour or less

Put what identifies the pipeline under `trust`, using that system's own names for it. **Name the exact project and branch,** and ask for protection if the system says so. `deploy.py` checks the rules for GitHub, GitLab and Azure DevOps. It can't check anyone else's.

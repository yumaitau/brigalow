# Administrator Guide 12 - Build pipelines

A build pipeline can upload files without a person signing in. They go through the same checks. Risky scripts still wait for a reviewer, and so does every Office file, program and installer. A pipeline can never approve anything.

There are two ways for a pipeline to sign in:

|  | Short-lived identity | API token |
|----|----|----|
| What it is | Proof from the build system of which pipeline is running | A password for the pipeline |
| Where it’s kept | Nowhere. The pipeline asks for a new one each time | In the build system’s secret store |
| How long it lasts | About five minutes on GitHub | Up to 30 days |
| Tested with | GitHub Actions | Any build system that can use `curl` |

**Use a short-lived identity if you can.** There’s nothing to steal, renew or forget about.

## 12.1 Trust a GitHub pipeline

GitHub signs identities for everyone who uses it, so Brigalow has to know exactly which pipeline is yours.

1.  Open a working session (*Azure Deployment Guide*, section 12), signed in as an administrator.

2.  Find your repository’s permanent number. It stops someone else using the name if the repository is ever deleted:

    ``` bash
    gh api repos/example-org/scripts --jq .id
    ```

3.  Find the ID of your **automatic** policy. If yours isn’t called `scripts-auto`, change the name:

    ``` bash
    api "$B/v1/orgs/$ORG/projects/$PROJECT/policies/scripts-auto" | jq -r .id
    ```

4.  Save this as `$W/pipelines.json`, with your own values:

    ``` json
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
            "workflow_ref": "example-org/scripts/.github/workflows/sign.yml@refs/heads/main"
          }
        ]
      }
    ]
    ```

    All four lines under `trust` are needed, and each has to match exactly. For another pipeline, add another block to `trust`.

5.  Add `--pipelines "$W/pipelines.json"` to `$W/app-command`, then run it. Leave it there. If a later run doesn’t have it, those pipelines can’t sign in.

6.  On GitHub, protect the branch, so changes to it need a review.

> **Warning:** Anyone who can change that branch can send files as this pipeline.

The *User Guide* has the pipeline itself. In Brigalow, its files show as uploaded by **example-org/scripts on GitHub**. The audit log also has its full identity, with the branch.

**If you change your signing policies, change `policy` in this file too.** Otherwise, everything the pipeline sends is rejected.

## 12.2 Stop trusting a pipeline

Take its block out of `pipelines.json` and run `$W/app-command`. It can’t sign in once the new version of the site has started, which takes a minute or two. The **Users** page doesn’t list these pipelines.

## 12.3 See which pipelines were refused

![A refused pipeline in the audit log](images/audit-refused.png)

*Figure 1. A refused pipeline in the audit log*

Open **Audit log** and choose **Sign-ins and access**. Each entry says which pipeline it was, or which API token, and why:

| Reason | What to do |
|----|----|
| Brigalow doesn’t trust its repository, branch or workflow file | If it’s yours, compare `pipelines.json` with what the entry says. If it isn’t, nothing got in |
| Its identity had expired | Ask for a new identity for each request, as the pipeline in the *User Guide* does |
| Its identity was made for something else | Check the organisation ID after `brigalow:` in the pipeline |
| Its API token has expired | Create a new one |
| Its API token has been turned off | Find out who’s still using it. **If you turned it off because it was stolen, tell your security team** |
| Whoever made its API token is blocked | Create a new one from your own account |

For a GitHub pipeline, the entry also has the run number, so you can find it on GitHub.

**Some refusals aren’t recorded.** Nobody can clear the audit log, and anyone on GitHub can get a real identity, so Brigalow limits them. It records the same pipeline and reason once an hour. After 50 in an hour, one entry says there were more. Made-up tokens are refused without an entry, because they could be from anyone.

## 12.4 Create an API token

A token can upload the same types of file as the person who made it. For a program or installer, the pipeline also has to say where it came from. The *User Guide* shows how.

1.  Open a working session, signed in as an administrator.

2.  Create the token. This one lasts 30 days, which is the longest allowed. Use the ID of your **automatic** policy. Section 12.1 shows how to find it:

    ``` bash
    api "$B/v1/orgs/$ORG/tokens" --data "{\"project\":\"$PROJECT\",\"policy\":\"<policy ID>\",\"expires_at\":$(( $(date +%s) + 2591000 ))}"
    ```

3.  Copy `token` from the answer straight into your build system’s secret store. Brigalow can’t show it again.

4.  Keep `id` somewhere. You need it to turn the token off.

## 12.5 Turn a token off

``` bash
api "$B/v1/orgs/$ORG/tokens/<id>" --request DELETE
```

Blocking the person who made a token also turns it off.

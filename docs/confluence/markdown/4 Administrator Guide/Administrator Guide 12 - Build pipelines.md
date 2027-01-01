# Administrator Guide 12 - Build pipelines

A build pipeline can upload files without a person signing in. They go through the same checks. Risky scripts still wait for a reviewer, and so does every Office file, program and installer. A pipeline can never approve anything.

There are two ways for a pipeline to sign in:

|  | Short-lived identity | API token |
|----|----|----|
| What it is | Proof from the build system of which pipeline is running | A password for the pipeline |
| Where it’s kept | Nowhere. The pipeline asks for a new one each time | In the build system’s secret store |
| How long it lasts | Minutes. On GitLab, as long as the job may run | Up to 30 days |
| Tested with | GitHub Actions, GitLab 19.7 and Azure DevOps | Any build system that can use `curl` |

**Use a short-lived identity if you can.** There’s nothing to steal, renew or forget about.

**A developer who’s also an approver could approve a script they wrote themselves,** if a build sent it. Brigalow knows which build and commit that was, not who wrote what’s in it. The page shows the commit and reminds them, but doesn’t stop them. So protect the branch first, as below, or name reviewers in the policy who can’t change the repository. `docs/guides/pipelines.md` says more, and covers going back to an earlier release.

## 12.1 Before you trust any pipeline: protect its branch

**Anyone who can change the branch can send files as its pipeline.** A developer who’s also an approver could then approve their own script, because Brigalow only knows which build sent it. Brigalow can’t see how your branches are set up. GitHub and GitLab tell it whether there’s any protection, and not what it is. Azure DevOps tells it nothing. So check this yourself, before the first build is trusted.

|  | Where | What to choose |
|----|----|----|
| Azure DevOps | **Repos**, **Branches**, the three dots beside the branch, **Branch policies** | Turn on **Require a minimum number of reviewers**, with at least 1. Leave **Allow requestors to approve their own changes** off, and turn on **Prohibit the most recent pusher from approving their own changes**. Under **When new changes are pushed**, choose **Reset all code reviewer votes**, or somebody could get a harmless change approved and then add to it. Then look at the branch’s security: nobody should have **Bypass policies when pushing** or **Bypass policies when completing pull requests** |
| GitHub | The repository’s **Settings**, **Rules**, **Rulesets** | A rule for the branch that needs a pull request, at least 1 approval, and **Require approval of the most recent reviewable push**. Turn on **Dismiss stale pull request approvals when new commits are pushed** too. Leave the bypass list empty |
| GitLab | **Settings**, **Repository** for the branch, and **Merge requests** for approvals | Protect the branch, let nobody push to it directly, and need an approval from someone other than the author. Some of GitLab’s plans don’t have approvals |

**Then try it.** Have a developer change one line on that branch without anyone’s approval. It should be refused. Then have them get one approved, and push another line before it’s merged. It should need approving again. Keep a picture of the settings with your change record, and look at them again when you review who has access (SOP 5).

## 12.2 Trust a GitHub pipeline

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
            "workflow_ref": "example-org/scripts/.github/workflows/sign.yml@refs/heads/main",
            "ref_protected": "true"
          }
        ]
      }
    ]
    ```

    All five lines under `trust` are needed, and each has to match exactly. For another pipeline, add another block to `trust`.

    **`ref_protected`** means that GitHub has to say the branch or tag is protected. If somebody takes all its protection away, its builds are refused from then on. Put it on the branch first, as in “Before you trust any pipeline”.

5.  Add `--pipelines "$W/pipelines.json"` to `$W/app-command`, then run it. Leave it there. A later run without it stops and changes nothing.

The *User Guide* has the pipeline itself. In Brigalow, its files show as uploaded by **example-org/scripts on GitHub**. The audit log also has its full identity, with the branch.

**If you change your signing policies, change `policy` in this file too.** Otherwise, everything the pipeline sends is rejected.

## 12.3 What GitHub’s word for it is worth

GitHub’s documentation says that `ref_protected` is true if “branch protections or rulesets are configured for the ref that triggered the workflow run”. That’s from its [list of variables](https://docs.github.com/en/actions/reference/workflows-and-actions/variables), under `GITHUB_REF_PROTECTED`. The identity has a claim with the same name. GitHub lists it among [the ones it supports](https://token.actions.githubusercontent.com/.well-known/openid-configuration), and doesn’t explain it on its [page about identities](https://docs.github.com/en/actions/reference/security/oidc). We looked on 1 January 2027, and haven’t tried each kind of protection ourselves.

|  | What GitHub says |
|----|----|
| A branch with a protection rule | Protected |
| A branch with a ruleset | Protected on GitHub.com. On your own GitHub Enterprise Server, not known: its documentation leaves rulesets out |
| A tag | The sentence covers tags too, because a ref can be a tag. Nothing says more than that, so try yours |
| A pull request | Not known. It doesn’t matter here, because `ref` has to name a branch or a tag |

**It only says that there’s some protection.** It doesn’t say which rules there are, whether they need a second person, who can get around them or switch them off, or since when. A rule that only stops people from deleting the branch may count. So you still have to look at the settings yourself, as in “Before you trust any pipeline”.

Azure DevOps doesn’t send anything like it, so there Brigalow can’t tell at all.

## 12.4 If a branch isn’t protected, and you’ve decided that’s all right

A small repository with one person in it may have no protection, and some GitHub plans don’t offer it for private repositories. If your organisation accepts that, use this line **in place of** `ref_protected`:

``` json
"allow_unprotected_branch": "true"
```

It means that anybody who can push to that branch can send files as its build. Write down who decided it, and why. The deployment tool names the branch every time it runs.

## 12.5 If you trusted a GitHub pipeline before version 1.121

**It goes on working, and nothing changes by itself.** The next time you run `$W/app-command`, the tool lists each rule that doesn’t ask for protection. For each of them:

1.  Check that the branch is protected.
2.  Add `"ref_protected": "true"` to its block in `pipelines.json`.
3.  Run `source "$W/app-command"` again, then run the pipeline once.

If it’s refused now, the audit log says why, as in “See which pipelines were refused”. Protect the branch and run the pipeline again. If its builds can’t wait for that, use `allow_unprotected_branch` in place of the line until then. Once a rule has asked for protection, the tool doesn’t take it back without one of the two.

A rule you add later has to ask from the start. If you add one in the very first run after the upgrade, the tool can’t tell it from your old ones, so look at its list.

If you don’t use the Azure tool, add `"ref_protected": "true"` to the rule’s `claims` in your identity file. Brigalow doesn’t check that for you.

## 12.6 Trust a GitLab pipeline

Follow the steps for GitHub, with this block in `pipelines.json` instead. If you use both, put both in the list. It works with your own GitLab server or gitlab.com, as long as Brigalow can reach it.

``` json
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

- **`project_id`** stops someone else using the name if the project is ever deleted. It’s on the project’s page, under the three dots.
- **`ref_type`** tells a branch from a tag with the same name.
- **`ref_protected`** stops people who can push, but can’t change protected branches.
- **`pipeline_source`** keeps out merge requests, which anyone who can open one could use.

We tested this with a real GitLab server:

![A push to the trusted branch was signed. A push to another branch, a merge request and a tag were refused. Those show as Passed because our test expected the refusal](images/gitlab-pipelines.png)

*Figure 1. A push to the trusted branch was signed. A push to another branch, a merge request and a tag were refused. Those show as Passed because our test expected the refusal*

## 12.7 Trust an Azure DevOps pipeline

It’s for Azure DevOps Services, not Azure DevOps Server. Follow the steps for GitHub, with this block instead:

``` json
{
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
}
```

**You don’t have to look these up.** The person setting up the pipeline runs it once before you trust it. It stops, and its log has all five values and the address for `issuer`. None of them are secret. Before you add them, check two things with that person:

- `rpo_ref` is the branch you mean, and you’ve protected it
- `def_id` is the number after `definitionId=` in the pipeline’s address

All five lines under `trust` are needed. Brigalow won’t start with fewer.

**Azure DevOps has a weakness the others don’t.** It gives every identity the same audience, whoever it’s for. So any service or build step that’s given this pipeline’s identity could use it to send files to Brigalow as this pipeline, until it expires a few minutes later. It could never approve anything. To limit that:

- Never send the pipeline’s identity to a service you don’t trust.
- Limit who can edit the pipeline and push to its branch. The identity doesn’t say which YAML file ran.
- Use each pipeline with one Brigalow organisation only.

## 12.8 Stop trusting a pipeline

Take its block out of `pipelines.json` and run `source "$W/app-command"`. If it was the only one, put `--turn-off pipelines` in `app-command` in place of `--pipelines` and its file, run it, then take that out again. The pipeline can’t sign in once the new version of the site has started, which takes a minute or two. **Users** then no longer lists it under **Builds that need no token**. Files it had already sent stay where they were. If somebody else may have been using it, follow SOP 27.

## 12.9 See which pipelines were refused

![A refused pipeline in the audit log](images/audit-refused.png)

*Figure 2. A refused pipeline in the audit log*

Open **Audit log** and choose **Sign-ins and access**. Each entry says which pipeline it was, or which API token, and why:

| Reason | What to do |
|----|----|
| Brigalow doesn’t trust its repository, branch or workflow file | If it’s yours, compare `pipelines.json` with what the entry says. If it isn’t, nothing got in |
| The build system says that nothing protects its branch or tag | Protect the branch, then run the pipeline again. If somebody took the protection away, find out who and why |
| Its identity had expired | Ask for a new identity for each request, as the pipeline in the *User Guide* does |
| Its identity was made for something else | Check the organisation ID after `brigalow:` in the pipeline |
| Its API token has expired | Create a new one |
| Its API token has been turned off | Find out who’s still using it. **If you turned it off because it was stolen, tell your security team** |
| Whoever made its API token is blocked | Create a new one from your own account |
| Whoever made its API token is no longer an administrator | Create a new one from your own account. If they should still be one, their token works again once they have the role and, for a group, have signed in |

The entry also has the run number, so you can find it in the build system.

**Some refusals aren’t recorded.** Nobody can clear the audit log, and anyone on GitHub can get a real identity, so Brigalow limits them. It records the same pipeline and reason once an hour. After 50 in an hour, one entry says there were more. Made-up tokens are refused without an entry, because they could be from anyone.

## 12.10 Create an API token

A token can upload the same types of file as the person who made it. For a program or installer, the pipeline also has to say where it came from. The *User Guide* shows how.

1.  Open a working session, signed in as an administrator.

2.  Create the token. This one lasts 30 days, which is the longest allowed. Use the ID of your **automatic** policy. Section 12.1 shows how to find it:

    ``` bash
    api "$B/v1/orgs/$ORG/tokens" --data "{\"project\":\"$PROJECT\",\"policy\":\"<policy ID>\",\"expires_at\":$(( $(date +%s) + 2591000 ))}"
    ```

3.  Copy `token` from the answer straight into your build system’s secret store. Brigalow can’t show it again.

4.  **Users** now lists the token under **API tokens**, with its ID. You need that to turn it off.

5.  **It works only while you’re an administrator.** If you change jobs, somebody else has to make a new one first. Every administrator gets an email about a new token.

6.  **Note where you put it,** with its ID. Brigalow can show you when it was last used and which files it sent, but not which computer has it.

**Before it runs out,** the **Overview** warns administrators from 5 days before, and they get an email then and again a day before. Make a new token, put it where the old one was, then turn the old one off. The warning goes when you do. Tokens made to last less than a week don’t have a warning.

## 12.11 See which builds are trusted

**Users** lists every build that can send files, in two parts. You need the **Administrator** role.

| Part | What’s in it | How to stop one |
|----|----|----|
| **API tokens** | Who made each token, where it sends, when it was last used and when it stops working | Turn the token off, as below |
| **Builds that need no token** | Each build in the server’s settings: its build system, what its identity has to say, its branch, and the project and policy it sends to | Whoever runs the server takes it out of the `--pipelines` file and runs the `app` stage again |

![Builds that need no token, on the Users page](images/trusted-builds.png)

*Figure 3. Builds that need no token, on the Users page*

**For each build that needs no token, check two things:**

1.  **It’s still wanted.** Ask whoever looks after that repository. Someone who has left may have added it.
2.  **Its branch is protected,** as in “Before you trust any pipeline”. If the list has **protected branch or tag** for a build from GitHub or GitLab, it’s refused when there’s no protection at all. That doesn’t say what the protection is, and Azure DevOps doesn’t say anything, so look at the settings too. The deployment tool names every branch each time you run it with `--pipelines`, as a reminder.

**Any branch** means the rule doesn’t name one, so anyone who can push to that repository can send files as that build. The deployment tool doesn’t accept that for GitHub, GitLab or Azure DevOps. If the list says that uploads don’t use a build’s policy now, nothing it sends gets signed: change `policy` in the file. The list is what the server started with, so a change shows after the next `app` stage.

## 12.12 Let someone send thousands of files

`Send-ForSigning.ps1` sends a folder of any size from PowerShell, and saves the signed copies. Give the person who runs it:

- the script. **Help** in Brigalow has it, under **Get a script signed from Visual Studio Code**, and so does `scripts/windows` in the source. If their computer only runs signed scripts, get it signed in Brigalow first. A reviewer has to approve it, because it saves files
- three IDs: `$ORG`, `$PROJECT` and `$APP`, which is Brigalow’s app in Microsoft Entra

They need the Submitter role and the Azure CLI, and then sign in as themselves. The *User Guide*, guide 12, shows them how. If they can’t use the Azure CLI, make them a token that lasts only as long as the work, and turn it off afterwards. Anyone who has it can send files as you until then, but can’t approve anything.

To run it every night, use a scheduled task with its own service account and a token. Keep the token in that account’s `BRIGALOW_TOKEN` environment variable. `$LASTEXITCODE` says how it went:

| Code | What it means |
|----|----|
| 0 | Everything that can be signed is signed |
| 1 | It had to stop. The message says why, and running it again carries on |
| 2 | Some files are waiting for a reviewer, or for a service that Brigalow can’t reach |
| 3 | Some files were blocked or rejected, or couldn’t be finished |

## 12.13 Let developers sign from Visual Studio Code

The same script lets people get one script signed while they’re writing it. **Help** in Brigalow has the steps for them, under **Get a script signed from Visual Studio Code**. It shows only if people can sign in with the Azure CLI, which the *Azure Deployment Guide* sets up.

You can save each of them some work:

1.  In that guide, choose **download the script**. Upload it to Brigalow, and have a reviewer approve it.
2.  Put the signed copy on everyone’s computer, as `Brigalow\Send-ForSigning.ps1` in their own user folder.
3.  Turn on `AllSigned` with Group Policy, if you haven’t. Without it, a program on someone’s computer could swap the script for another.

Do this again when a new version of Brigalow comes with a new script.

## 12.14 Turn a token off

Find its ID on the **Users** page, under **API tokens**. Then, signed in as an administrator:

``` bash
api "$B/v1/orgs/$ORG/tokens/<id>" --request DELETE
```

Blocking the person who made a token also turns it off, for good. Taking away their Administrator role stops it for as long as they don’t have the role. **Users** still lists it, as not working now, so that you can turn it off for good. If the role came from a group in Entra ID, Brigalow hears that it’s gone the next time they sign in. Someone who never signs in again keeps a working token for 30 days at most, so block people who leave.

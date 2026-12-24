# Let a build pipeline sign in without a password

A pipeline can send files to Brigalow and download the signed copies. There are two ways for it to sign in:

| | Short-lived identity | API token |
| --- | --- | --- |
| What it is | Proof from the build system of which pipeline is running | A password for the pipeline |
| Where it's kept | Nowhere. The pipeline asks for a new one each time | In the build system's secret store |
| How long it lasts | About five minutes on GitHub | Up to 30 days |
| Who sets it up | Whoever runs the Brigalow server | An administrator |
| Tested with | GitHub Actions | Any build system that can use `curl` |

**Use a short-lived identity if you can.** There's nothing to steal, renew or forget about.

Either way, the pipeline can only upload, see its own files and download them once they're signed. It can never approve anything, and risky files still wait for a person.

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
           "workflow_ref": "example-org/scripts/.github/workflows/sign.yml@refs/heads/main"
         }
       ]
     }
   ]
   ```

   All four lines under `trust` are needed, and each has to match exactly. For another pipeline, add another block to `trust`.

4. Add `--pipelines "$W/pipelines.json"` to `$W/app-command`, then run it. Leave it there. If a later run doesn't have it, those pipelines can't sign in.

5. On GitHub, protect the branch, so changes to it need a review. **Anyone who can change that branch can send files as this pipeline.**

If you ever change your signing policies, change `policy` in this file too.

## Set up the pipeline

The job needs permission to ask GitHub for an identity, and a runner that can reach Brigalow:

```yaml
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
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Sign
        shell: bash
        run: |
          # A new identity for each request, because each one lasts only a few minutes
          identity() {
            curl --fail --silent --show-error -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
              "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=brigalow:$ORG" | jq -er .value
          }

          curl --fail-with-body --silent --show-error --data-binary @"$FILE" -H "Authorization: Bearer $(identity)" \
            "$B/v1/orgs/$ORG/projects/$PROJECT/scripts?name=$FILE" -o upload.json || { cat upload.json; exit 1; }
          jq -r '.warnings[] | "::warning::\(.message)"' upload.json
          ID=$(jq -er .id upload.json)

          for try in $(seq 40); do
            STATUS=$(curl --fail --silent --show-error -H "Authorization: Bearer $(identity)" "$B/v1/orgs/$ORG/scripts/$ID" | jq -er .status)
            echo "$FILE: $STATUS"
            case $STATUS in scanning|signing|gating) sleep 15 ;; *) break ;; esac
          done
          [ "$STATUS" = signed ] || { echo "Not signed yet. See $B/orgs/$ORG/scripts/$ID"; exit 1; }

          mkdir -p signed
          curl --fail --silent --show-error -H "Authorization: Bearer $(identity)" \
            "$B/v1/orgs/$ORG/scripts/$ID/signed" -o "signed/$FILE"
```

If you keep Brigalow private, GitHub's own computers can't reach it. Run GitHub's runner on your own network, but never leave one connected to a public repository, because other people may be able to run their code on it.

In Brigalow, the pipeline shows up as **example-org/scripts on GitHub**. The audit log also has its full identity, with the branch.

## If it's refused

Open **Audit log** in Brigalow and choose **Sign-ins and access**. The entry says which pipeline it was, why it was refused, and its run number on GitHub:

> **example-org/scripts on GitHub** tried to use Brigalow, but was refused
>
> Brigalow doesn't trust its branch or tag (refs/heads/test). Run 20418833907


| Answer | What to check |
| --- | --- |
| 401 | Compare all four values with the pipeline, including the branch. The identity may also have expired, so ask for a new one each time |
| 404 | The organisation or project ID is wrong, or another pipeline uploaded that file |
| The file ends as **Rejected** straight away | `policy` isn't the ID of your automatic policy |
| GitHub says `ACTIONS_ID_TOKEN_REQUEST_URL` isn't set | The job is missing `id-token: write` |

**Not every refusal is in the audit log.** Nobody can clear the log, and anyone on GitHub can get a real identity, so Brigalow limits what it records:

- The same pipeline, refused for the same reason, is recorded once an hour.
- After 50 refusals in an hour, one entry says there were more. They're still refused.
- A made-up token or a forged identity is refused without an entry, because it could be from anyone.

API tokens are covered too. An entry says if a token was turned off, has expired, or was made by someone who's now blocked.

## Stop trusting one

Take its block out of `pipelines.json` and run `$W/app-command`. It can't sign in once the new version of the site has started, which takes a minute or two. To stop them all, take `--pipelines` out of the command.

## Other build systems

Any build system works if it can give a job an OpenID Connect identity that:

- is signed with RS256
- is made for `brigalow:<organisation ID>` and nothing else
- lasts an hour or less

Put what identifies the pipeline under `trust`, using that system's own names for it. **Name the exact project and branch.** `deploy.py` checks GitHub's rules for you, but it can't check anyone else's. We've only tested GitHub Actions.

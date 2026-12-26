# Real pipelines on the test site

On 24 December 2026 (Australian time), GitHub Actions pipelines sent scripts to our test site in Azure Australia East, waited, and downloaded the signed copies. We tested both ways for a pipeline to sign in.

## With no password

This pipeline asked GitHub to prove which one it was, and Brigalow trusted that. It ran [this workflow](no-password.yml), which signs one file. [The pipeline guide](../../guides/pipelines.md) now has one that signs a whole repository.

We ran three at once. All three had real identities from GitHub, but we'd told Brigalow to trust only one exact repository, branch and workflow file:

| Pipeline | What happened |
| --- | --- |
| The one we trusted | Accepted. The script was signed, and downloaded about a minute after the upload |
| The same one, from another branch | Refused, with a 401 |
| A different workflow file, on the trusted branch | Refused, with a 401 |

- **No password was stored anywhere.** Each identity lasted five minutes, and the pipeline asked for a new one for every request.
- The signature is valid, and Brigalow changed nothing else in the script.
- The site shows it was uploaded by **yumaitau/brigalow on GitHub**. The audit log has its full identity, with the branch.
- GitHub used its newer kind of identity, which has permanent numbers for the owner and the repository.
- We also gave the deployment tool a rule without the workflow file. It refused, and changed nothing.

## What the audit log says about refusals

When we first ran those pipelines, the audit log didn't mention the two refusals. We changed that, and tried again with everything in this table:

| What we sent | Answer | In the audit log |
| --- | --- | --- |
| The trusted pipeline, from another branch | 401 | The pipeline, the branch and workflow file Brigalow doesn't trust, and GitHub's run number |
| A different workflow file, on the trusted branch | 401 | The same, but only the workflow file |
| An API token we'd turned off, three times | 401 each time | One entry, which says it had been turned off |
| A made-up API token | 401 | Nothing, because it could be from anyone |
| A forged GitHub identity | 401 | Nothing, for the same reason |

The trusted pipeline still worked. All three entries also reached Microsoft Sentinel.

Nobody can clear the audit log, so refusals are limited to one an hour for each pipeline and reason, and 50 an hour in all. The automated tests check those limits.

### Pipelines that send only a fingerprint

These used to have a looser limit, of up to 600 entries a minute for each pipeline. Now all pipelines share the same one. We tried it on the test site:

| What we sent | Answer | In the audit log |
| --- | --- | --- |
| Five fingerprints and one script, from a branch Brigalow doesn't trust | 401 each time | One entry, with the branch, the workflow file and GitHub's run number |
| Three fingerprints, with an API token we'd turned off | 401 each time | One entry |
| A fingerprint with a made-up token, and one with a forged GitHub identity | 401 | Nothing |

## With an API token, and two kinds of line endings

This pipeline used the token commands in the *User Guide*. The token lasted an hour.

| | As Git gives it to Linux | With our `.gitattributes` lines |
| --- | --- | --- |
| Line endings when uploaded | Linux | Windows |
| Answer to the upload | 202, with the `unix-line-endings` warning | 202, with an empty `warnings` list |
| Result | Signed | Signed |
| The signed copy, checked with `osslsigncode` | Valid | Valid |
| After making its line endings all the same, as an editor can | **Broken** | Still valid |

- Both scripts were signed about 75 seconds after they were uploaded.
- Nothing in either script changed. Brigalow only added a signature to the end.
- The warning showed in the pipeline's log, and on the page for that script only.
- Our first try had an empty token, by mistake. Brigalow answered 401 and the pipeline stopped.
- We turned the token off afterwards. The audit log shows who made it, everything the pipeline did with it, and who turned it off.

## How the pipelines reached the site

The test site only accepts connections from one address, so GitHub's own computers can't reach it. We ran GitHub's runner on our network instead, in temporary Linux containers that took one job each. An organisation that keeps Brigalow private would need a runner on its own network too.

**Don't leave a runner like this connected to a public repository.** Other people may be able to run their code on it. Ours were there for a few minutes, and only while the tests ran.

## What we didn't test

- **Build systems other than GitHub Actions.**
- **A script that needs a reviewer.** The automated tests cover that, for both ways of signing in.

## Files

| File | What it is |
| --- | --- |
| [no-password.yml](no-password.yml) | The pipeline that signed in with no password |
| [live-pipeline-test.yml](live-pipeline-test.yml) | The one that used a token |
| [results.json](results.json) | What happened |
| [Pipeline-Identity-Test.ps1](Pipeline-Identity-Test.ps1) | The signed copy from the pipeline with no password |
| [Pipeline-Test-Linux-Endings.ps1](Pipeline-Test-Linux-Endings.ps1) | The signed copy of the script that got the warning |
| [Pipeline-Test-Windows-Endings.ps1](Pipeline-Test-Windows-Endings.ps1) | The signed copy of the other one |

You can [check the signatures yourself](../azure-australia-east/README.md).

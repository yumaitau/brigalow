# A real pipeline on the test site

On 24 December 2026 (Australian time), a GitHub Actions pipeline sent two scripts to our test site in Azure Australia East, waited, and downloaded the signed copies. It used the commands in the *User Guide*, and an API token that lasted an hour.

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

## How the pipeline reached the site

The test site only accepts connections from one address, so GitHub's own computers can't reach it. We ran GitHub's runner on our network instead, in a temporary Linux container that took one job. An organisation that keeps Brigalow private would need a runner on its own network too.

**Don't leave a runner like this connected to a public repository.** Other people may be able to run their code on it. Ours was there for a few minutes, and only while the test ran.

## What we didn't test

- **Build systems other than GitHub Actions.**
- **A script that needs a reviewer.** The automated tests cover that.
- **Signing in with a short-lived identity from the build system, instead of a token.** The automated tests cover the sign-in itself, but not sending a script with it.

## Files

| File | What it is |
| --- | --- |
| [live-pipeline-test.yml](live-pipeline-test.yml) | The pipeline |
| [results.json](results.json) | What happened |
| [Pipeline-Test-Linux-Endings.ps1](Pipeline-Test-Linux-Endings.ps1) | The signed copy of the script that got the warning |
| [Pipeline-Test-Windows-Endings.ps1](Pipeline-Test-Windows-Endings.ps1) | The signed copy of the other one |

You can [check the signatures yourself](../azure-australia-east/README.md).

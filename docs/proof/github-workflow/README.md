# The ready-made GitHub workflow: evidence

On 26 December 2026, we ran the workflow from Brigalow's Help page, **Sign every script from GitHub**, on GitHub's own Linux and Windows computers. The design is in [decision 0015](../../decisions/0015-build-pipelines.md).

The repository had three scripts. One restarts a service, and one was in a `.github` folder, which GitHub treats as hidden.

| Step | Linux | Windows |
|---|---|---|
| A push started the workflow | Failed, because one script needed a reviewer. Nothing was published | The same |
| We chose **Re-run failed jobs**, with the script approved | Passed, and published all three signed copies | The same |

The reason was in GitHub's own list, with the file and line:

![GitHub's page for the failed run, with a warning for line 2 of Restart-PrintSpooler.ps1](waiting.png)

![GitHub's page for the run that passed, with an artifact called signed](signed.png)

The grey boxes cover the name of the person whose account started the runs.

## What was real, and what wasn't

GitHub's computers can't reach our test site, so **a stand-in played Brigalow's part**, on the same computer as the workflow. It pretended to check, approve and sign.

Everything else was real: GitHub's identity for the workflow, the script that sends the files, the list of warnings, the re-run and the artifact. We took the workflow straight from the Help page. We only changed the branch, the runner and Brigalow's address, and added a step that starts the stand-in.

Two other tests cover the rest:

- [Real GitHub pipelines](../pipeline/README.md) signed in to our test site with the same kind of identity.
- [Azure DevOps](../azure-devops/README.md) used the same script to get a whole repository signed there.

## What we fixed along the way

GitHub leaves hidden files out of an artifact unless it's told not to. Signed scripts from a folder such as `.github` would have gone missing without a word. The workflow now asks for them, and a test makes sure it keeps doing so.

## Not tested

- This workflow with the real site, from a runner on your own network.
- GitHub Enterprise Server.

# 0015: Signing a whole repository from a build pipeline

Status: accepted. Date: 26 December 2026.

## The problem

A pipeline could already send Brigalow a file and collect the signed copy. But each team had to write that itself, one file at a time. A risky script also needed a new approval on every build, even when nobody had changed it. So people would either stop using it, or stop reading what they approved.

## Decision

1. **One script does it all,** and it's the one that already sends folders. With `-Pipeline` it works in Azure DevOps, GitHub Actions and GitLab, on Windows or Linux.
2. **It signs in as the pipeline.** The build system proves which pipeline is running, for a few minutes. There's no password to store, and nothing to put in a service connection.
3. **It asks before it sends.** It gives Brigalow each file's name and SHA-256, and Brigalow says which ones this pipeline has sent before. Those aren't checked or approved again, because they're exactly the same. A pipeline only ever hears about its own files.
4. **A build fails while a file is waiting for a reviewer.** That way, nothing unsigned is published by accident. A team can choose a pass with a warning instead.
5. **Every PowerShell and Office file has to end up signed,** or the build fails. A file that can't be sent, or that seems to be signed already, isn't left out quietly. Someone has to name it.
6. **What Brigalow finds goes in the build's own list,** with the file and the line.
7. **The first run says what to trust.** A pipeline that isn't trusted prints the facts an administrator needs, so nobody has to look up five IDs.

8. **In Azure DevOps, it tries again by itself.** The ready-made pipeline has a schedule that runs every half hour until a build passes. We could have had Brigalow start the build instead. That would need another secret, and a way out to Azure DevOps from a server that has few. GitHub's schedules never stop, so there a person chooses **Re-run failed jobs**.

## What has to stay true

- **Nothing in the repository can give the build orders.** Build systems obey some of what a step prints. File names, findings and reviewers' reasons are changed so that they can't be read that way.
- **A file that was stopped or blocked since is never handed over,** even if this pipeline was given it before.
- A file that was blocked more than a day ago is checked again, because the rules may have changed.

## Limits

- Azure DevOps gives every identity the same audience, so another service that was sent this pipeline's identity could use it here for up to ten minutes. The guide says how to limit that.
- Azure DevOps Server can't prove who a pipeline is, so it needs a token.
- A pipeline can't collect a file that a person sent. It sends its own copy.

# 0013: Signing from Visual Studio Code

Status: accepted. Date: 26 December 2026.

## The problem

People write PowerShell in Visual Studio Code. To get a script signed they had to leave it, find the website, upload the file, wait, and then look up each line number back in the editor.

## Decision

1. **Brigalow gives people a task for Visual Studio Code,** on a Help page, with their organisation's details filled in. They paste it once. After that, **Ctrl+Shift+B** sends the open script, and each thing Brigalow found is underlined on its line.
2. **The task runs `Send-ForSigning.ps1`,** which already sent folders. It can now send one file, and it writes each finding on a line that Visual Studio Code understands. There's nothing new to install or update, and no new way in to the server.
3. **It signs people in as themselves,** with the Azure CLI. There's no token to keep. What they send is theirs, so they can't approve it, as on the website.
4. **The task asks PowerShell to run only a signed copy of the script.** The script is in the person's own folder, where other programs could change it. Group Policy wins over the task, so set `AllSigned` there too. A program that's already running as that person could still change the task itself, or do anything else they can.
5. **The signed copy goes in a folder called `Signed`,** and never over the original, or over a file that didn't come from here. Editing a signed copy breaks its signature.

## Why not an extension

An extension could do more, but it's another program for people to install, trust and update, and some organisations don't allow them. A task is a few lines that anyone can read. We may still make one if people ask.

## Limits

- It needs Windows, the Azure CLI, and command-line sign-in turned on in Brigalow. The Help page isn't offered otherwise.
- It's for scripts and Office files. Programs and installers need the website, which asks where they came from.
- An Office file's findings are about its macros, so they're all shown against the first line.
- If a reviewer has to read the script, someone has to run the task again to collect the signed copy.

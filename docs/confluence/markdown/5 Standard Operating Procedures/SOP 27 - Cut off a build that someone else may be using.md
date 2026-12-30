# SOP 27 - Cut off a build that someone else may be using

| Procedure |  |
|----|----|
| Purpose | Stop a build’s token or identity that has been stolen, and find what was sent with it |
| Who | Administrator, and whoever runs the server if the build needs no token |
| When | Straight away |
| Time | 10 minutes, then as long as it takes to look through the files |

Whoever has it can send files as that build. They can’t approve anything, see other people’s files, or get past the checks. **A plain, harmless script is signed without a person, unless you’ve chosen that a person reads every one,** so start with those.

**Stop it**

1.  **If the build uses an API token,** find it on the **Users** page. Choose **See what it did** beside it first, and keep that page open: the link goes when the token does. Then turn the token off (*Administrator Guide*, “Turn a token off”). It stops at once. If you can’t, block the person who made it (SOP 3). That stops it too.
2.  **If the build needs no token,** first stop it where it comes from: turn off the pipeline in Azure DevOps, GitHub or GitLab, and lock its branch. Nobody can get a new identity then. One that’s already out works until it ends, which is never more than an hour.
3.  To stop that one as well, take the build out of `pipelines.json` and run `app-command`. That takes a minute or two.
4.  **If you can’t do either,** and files are being signed that shouldn’t be, stop the signing key (SOP 9). That stops signing for everyone.

**Find what was sent**

5.  **For a build that needs no token,** open **Scripts**, choose **All**, and search for the pipeline’s name. **For a token,** use the page you kept open in step 1. If you didn’t, open **Audit log** and search for the name of the person who made it. Either way, you see everything it sent, signed or not. Compare the times and tickets with the runs in your build system. **A file with no run behind it is the one to worry about.** Brigalow records which build and run an identity names. It doesn’t record the address it came from.
6.  **Reject the ones that are waiting for a reviewer.** Cutting off the build doesn’t take them away, and a reviewer could still approve one. If a file says **Waiting to sign**, open it and choose **Stop this file**. Otherwise it’s signed as soon as the service it needs is back.
7.  Stop any signed file that shouldn’t have been (SOP 4).

**Start again**

8.  Find out how it got out. For a token, make a new one and put it straight into the build system’s secret store. For a build with no token, check who can change the branch and the pipeline’s file, then trust it again.

**Check it worked.** The build’s next attempt is refused. The audit log says **Tried to use Brigalow, but was refused**, and why.

**Record.** The time you found out, the time it stopped, and the list of files.

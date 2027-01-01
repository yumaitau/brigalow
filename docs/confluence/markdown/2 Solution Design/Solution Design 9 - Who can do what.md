# Solution Design 9 - Who can do what

![Signing in](images/signin.png)

*Figure 1. Signing in*

Entra ID says who someone is and which groups they’re in. Brigalow turns groups into roles, adds any roles an administrator has given, and removes everything if the person is blocked.

| Role | Can | Can’t |
|----|----|----|
| Submitter | Upload, and see their own uploads | See other people’s, or approve |
| Approver | See every upload, and decide on other people’s | Decide on one they sent themselves. Brigalow can’t tell who wrote a file that came from a build or through an API token |
| Auditor | See everything, including the audit log | Change anything |
| Project administrator | See every upload, and create projects and policies | Manage people |
| Administrator | Manage people and projects, and read the audit log | Change their own access, or manage keys |
| Key custodian | Manage keys | Upload or approve, ever |

**A role counts for the whole organisation, or for one project.** Submitter, Approver, Auditor and Project administrator can be given for one project, by an administrator or by a group. People who only have such roles see that project’s files and what they sent themselves. The database leaves out the rest. The audit log, threat lists, retention, email and **Users** stay closed to them, because those are about the whole organisation. If somebody has both kinds, the wider one counts. `docs/decisions/0023-teams.md` has the reasons, and the *Administrator Guide*, guide 15, how to use it.

Before a decision, and before anything that gives someone or something more power, Brigalow sends the browser through sign-in again unless the last answer is under five minutes old. What the person sent waits in the server’s memory, tied to that browser and that account, and is used only if the new answer still has every role they had. This needs no directory permission, so there’s no standing right to read your groups. The choice is explained in `docs/decisions/0017-checking-access-again.md`. When a file needs two approvals, whoever gave the first is checked again when the last one comes, from what their latest sign-in showed. `docs/decisions/0018-two-approvals.md` says exactly what that does and doesn’t guarantee.

Pipelines use a short-lived identity from the build system, or an API token limited to one project and one policy. They can upload, but risky scripts, and all Office files, programs and installers, still wait for a person. They can never approve.

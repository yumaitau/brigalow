# Solution Design 9 - Who can do what

![Signing in](images/signin.png)

*Figure 1. Signing in*

Entra ID says who someone is and which groups they’re in. Brigalow turns groups into roles, adds any roles an administrator has given, and removes everything if the person is blocked.

| Role | Can | Can’t |
|----|----|----|
| Submitter | Upload, and see their own uploads | See other people’s, or approve |
| Approver | See every upload, and decide on other people’s | Decide on their own |
| Auditor | See everything, including the audit log | Change anything |
| Project administrator | See every upload, and create projects and policies | Manage people |
| Administrator | Manage people and projects, and read the audit log | Change their own access, or manage keys |
| Key custodian | Manage keys | Upload or approve, ever |

Pipelines use a short-lived identity from the build system, or an API token limited to one project and one policy. They can upload, but risky scripts, and all Office files, programs and installers, still wait for a person. They can never approve.

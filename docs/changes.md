# What each version changes

For whoever runs Brigalow. Each version has a tag, such as `v1.84`, and the documents have the same number. The bottom of the **Help** page says which one a site runs.

To upgrade, follow SOP 14 in the [Standard Operating Procedures](documents/Brigalow-Standard-Operating-Procedures.pdf). Going back is quick if no version between the two changes the database. If one does, it also means going back to a copy of the database.

| Version | Date | What's new | Changes the database? | What you have to do |
| --- | --- | --- | --- | --- |
| 1.84 | 30 December 2026 | If a file needs two approvals, whoever gave the first has to be an approver still when the last one comes. The first administrator is told what to check if they can't get in. **Policies** names a policy that uploads need and that isn't there. An author who's made a mistake is told what to do. Reviewers can see when a newer file with the same name is waiting. A command-line sign-in with an old token no longer brings back a role that's been taken away | No | If your files need two approvals, tell reviewers that they may be asked to approve a file again when the second approval comes over 12 hours after their last sign-in. Sign `Send-ForSigning.ps1` and hand it out again |
| 1.83 | 30 December 2026 | Brigalow asks your organisation's sign-in again before a decision, and before anything that gives someone more access. An approval stops counting if whoever gave it is blocked before the file is signed. Administrators get an email when someone is made an approver or administrator. Several programs in the queue no longer hold up a script. The **Help** page shows the version | No | Tell reviewers they may see *Checking that you still have access* for a moment. If your sign-in asks for a second factor every time, they'll be asked more often. Sign `Send-ForSigning.ps1` and hand it out again |
| 1.82 | 30 December 2026 | Two files in a folder whose names differ only in capitals. A way to correct the organisation's name. The deployment tool stops for a missing group or a slip in a network range. Clearer messages in build pipelines | No | Sign `Send-ForSigning.ps1` and hand it out again |
| 1.81 | 29 December 2026 | Documents only | No | Nothing |
| 1.80 | 29 December 2026 | Look-alike letters in a script's names need a reviewer. A request that was changed in the database isn't signed | No | Nothing more. The daily check may ask for a reviewer for scripts signed before |
| 1.79 or earlier | | Listed in [`documents.json`](documents/documents.json) | 1.76 was the last one that did | Upgrade straight to the newest. You don't have to stop at the ones between |

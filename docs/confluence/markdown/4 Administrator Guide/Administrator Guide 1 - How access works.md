# Administrator Guide 1 - How access works

## 1.1 Two places roles come from

![How Entra ID groups become Brigalow roles](images/entra-setup.png)

*Figure 1. How Entra ID groups become Brigalow roles*

| Where | How it works | Good for |
|----|----|----|
| **Groups in Microsoft Entra ID** | People in the group get the role when they sign in. You change it in Entra ID | Organisations that already manage access with groups, reviews and joiner-leaver processes |
| **Brigalow’s Users page** | An administrator ticks the role. It takes effect at the next sign-in | Small teams, and reviewers who change often |

You can use both. A person has every role they get from either place, so taking a role away means checking both.

**Key custodian always comes from a group.** It controls the signing keys, so running the site never leads to the keys.

**Auditor and Project administrator are given on the Users page.** The Azure installation sets up four groups, and these two roles don’t have one.

## 1.2 What each role can do

|  | Submitter | Approver | Auditor | Project administrator | Administrator | Key custodian |
|----|----|----|----|----|----|----|
| Upload files | Yes |  |  |  |  | Never |
| Read all uploads | Own only | Yes | Yes | Yes | Yes |  |
| Approve or reject |  | Yes, not own |  |  |  | Never |
| Create projects and policies |  |  |  | Yes | Yes |  |
| Manage people |  |  |  |  | Yes |  |
| Read the audit log |  |  | Yes |  | Yes |  |
| Manage signing keys |  |  |  |  |  | Yes |

“Never” means the restriction wins even if the person has another role that would allow it.

## 1.3 Rules nobody can get around

- Nobody can approve their own upload.
- Nobody can get Office macros, a program or an installer signed without a reviewer.
- Nobody can change their own access.
- Nobody can override a block.
- Key custodians can’t upload or approve, whatever other roles they have.

## 1.4 Keep duties apart

| Don’t give one person | Because |
|----|----|
| Administrator and key custodian | They could change who approves files and also control the keys |
| Azure **Owner** and key custodian, day to day | They could change the site and its keys. Use temporary access instead |
| Only one approver in total | Their own uploads could never be approved, and holidays would stop work |

Have at least two administrators and at least two approvers. An administrator can’t change their own access, so a second one is the way back in.

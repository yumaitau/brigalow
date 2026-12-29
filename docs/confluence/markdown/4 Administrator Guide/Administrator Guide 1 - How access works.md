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

## 1.2 Brigalow checks again before it matters

Someone stays signed in for up to an hour. If your organisation’s sign-in hasn’t confirmed them in the last five minutes, Brigalow asks it again before it saves any of these:

- approving or rejecting a file, or saying that a signed file is fine
- giving someone a role, or unblocking them
- adding a key, giving it a certificate or turning it on
- creating a policy or a signing window, or changing how long files are kept

Their browser goes to your sign-in page and comes straight back, usually without them doing anything. Then Brigalow saves what they chose. It needs no permission beyond the ones it was installed with, and there’s nothing to set.

| What happens | What they see |
|----|----|
| They still have the role | *Checking that you still have access*, for a moment |
| They’ve lost it, such as by being taken out of a group | **Your access has changed.** Nothing is saved, and they’re signed out everywhere else |
| Your sign-in can’t be reached, or doesn’t answer Brigalow | An error from your sign-in, or **Brigalow couldn’t check your access**. Nothing is saved |
| They sign in with another account | **You signed in as someone else.** Nothing is saved |

**Some things never wait for this,** because in an emergency your sign-in may be what’s broken: blocking someone, signing them out, stopping a file, disabling a key, and keeping every file for good.

**It has limits:**

- Microsoft can take a few minutes to notice that someone has left a group. To stop someone at once, block them in Brigalow.
- Until their session ends, someone who’s lost a group role can still read what they could before. **Only sign them out** ends that.
- If your sign-in asks for a second factor every time, reviewers will be asked more often.
- Decisions through the API need a sign-in from the last five minutes too. The answer is 428 without one. The Azure CLI often reuses an older one, so decide on the website.
- The API’s own routes for keys, policies and API tokens don’t ask again, because the installation uses them before anyone can sign in to the website. They still need the right role, and none of them gets a file past a reviewer.
- What someone sent waits for up to 15 minutes while they sign in. If they start again in another tab, only the latest one is kept.

**If a file needs two approvals** and one of the approvers is blocked before it’s signed, it isn’t signed. The page says so, and the author uploads it again.

## 1.3 What each role can do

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

## 1.4 Rules nobody can get around

- Nobody can approve their own upload.
- Nobody can get Office macros, a program or an installer signed without a reviewer.
- Nobody can change their own access.
- Nobody can override a block.
- Key custodians can’t upload or approve, whatever other roles they have.

## 1.5 Keep duties apart

| Don’t give one person | Because |
|----|----|
| Administrator and key custodian | They could change who approves files and also control the keys |
| Azure **Owner** and key custodian, day to day | They could change the site and its keys. Use temporary access instead |
| Only one approver in total | Their own uploads could never be approved, and holidays would stop work |

Have at least two administrators and at least two approvers. An administrator can’t change their own access, so a second one is the way back in.

# Administrator Guide 1 - How access works

## 1.1 Two places roles come from

![How Entra ID groups become Brigalow roles](images/entra-setup.png)

*Figure 1. How Entra ID groups become Brigalow roles*

| Where | How it works | Good for |
|----|----|----|
| **Groups in Microsoft Entra ID** | People in the group get the role when they sign in. You change it in Entra ID | Organisations that already manage access with groups, reviews and joiner-leaver processes |
| **Brigalow’s Users page** | An administrator ticks the role. It takes effect at the next sign-in | Small teams, and reviewers who change often |

You can use both. A person has every role they get from either place, so taking a role away means checking both.

**A role counts for every project, unless you give it in one project only.** Guide 15 says how to keep teams from seeing each other’s files.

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
- The API’s own routes for keys, policies and API tokens don’t ask again, because the installation uses them before anyone can sign in to the website. They still need the right role. None of them gets an uploaded file past a reviewer. **Signing a fingerprint is different:** an administrator or project administrator can make a policy for it that needs no approval, and Brigalow never sees that file. Don’t activate a key for fingerprints unless you need one.
- What someone sent waits for up to 15 minutes while they sign in. If they start again in another tab, only the latest one is kept.

## 1.3 When nobody is using a page

|  |  |
|----|----|
| What it does | Locks a session that nobody has used for 15 minutes, and hides what’s on the screen. A box on the page warns people two minutes before, or halfway if you chose less than four minutes. If they move the mouse, press a key or choose **Keep it open**, it says that the page stays open, and goes after a few seconds. It says that only once the server has agreed. Otherwise the page says **You’re signed out**, and **Sign in** leads back to it |
| What counts as use | Moving the mouse, typing, scrolling, or opening a page. Somebody reading a long script stays signed in. A page that refreshes itself doesn’t count, and nor does one that waits for a reviewer. **Sending a folder does count,** until its last file is sent, or it would stop after 15 minutes. So that page doesn’t lock while it sends, for up to the hour. Ask people to lock their computer if they walk away |
| After that | Your sign-in service is asked for a full sign-in, even if it still remembers the browser, for 12 hours or until somebody signs out. **Somebody who knows how can take that request out of the address,** so lock the computer as well. Entra ID can send Brigalow the time of the last sign-in, which closes that: add `auth_time` as an optional claim of the ID token in the app registration |
| What’s lost | Anything on a form that wasn’t sent, apart from a reviewer’s reason for a rejection |
| The longest | One hour from signing in, however much somebody uses it. What they were typing stays on the screen until they leave the page. A folder that’s still being sent stops then, and carries on once they’ve signed in and chosen it again |
| Signing out | Also signs out of Entra ID. Other Microsoft sites in the same browser may sign the person out too |
| Addresses | The audit log has the network address of each request. Behind your own proxy or VPN, it’s the address of that |

![Signing out goes on to your organisation’s sign-in](images/signing-out.png)

*Figure 2. Signing out goes on to your organisation’s sign-in*

**A new site starts with this.** A site from before version 1.109 has none of it until you turn it on, and **Users** says so under **Check who has these roles**:

1.  Tell people that signing out of Brigalow will sign them out of Microsoft in that browser.

2.  Let Entra ID send people back to Brigalow afterwards. Without this, they end on Microsoft’s own page:

    ``` bash
    az ad app update --id "$APP" --public-client-redirect-uris "$B/auth/$ORG/entra/callback" "$B/orgs/$ORG/signed-out"
    ```

    `$APP` is the client ID in `entra.json`.

3.  Add `--lock-after 15` to `$W/app-command`, then run `source "$W/app-command"`.

4.  Sign in, leave the page alone, and check that it warns you after 13 minutes and locks after 15. Then open **Audit log**, open your own newest entry, and check that `network_address` is yours.

You can choose from 1 to 60 minutes. The ISM asks for 15 at most (ism-0428), so **Users** tells administrators if it’s longer. To turn all of it off again, use `--lock-after off`.

**If you upgrade from a version between 1.109 and 1.118,** the **Folders** pages lock like every other page. In those versions they didn’t lock or warn by themselves, though the server still ended the session, and using them didn’t keep it open. There’s nothing to set.

**With Docker or Helm,** put this in `config.toml`, and your provider’s `end_session_endpoint` in `identity.json` as `logout_url`:

``` toml
[session]
lock_after_minutes = 15

[client_address]
header = "x-forwarded-for"
proxies = 1
```

`proxies` is how many of your own servers pass the request on. Brigalow believes only what those wrote. **If nothing of yours is in front of Brigalow, leave `[client_address]` out,** because then anyone could write that header.

## 1.4 Two people for policies and keys

Who can sign, and with what, is decided by two things: **policies** and **keys**. Normally one administrator can make a policy, and one key custodian can switch a key on. You can ask for a second person for both. It’s off unless you choose it.

|  | With the setting on |
|----|----|
| **A new policy** | It waits on the **Policies** page, under **Waiting for a second administrator**. Nothing can use it. Any administrator or project administrator except whoever proposed it can choose **Confirm policy**. Any of them can choose **Remove proposal** |
| **A key** | Whoever loaded its certificate can’t activate it. Another key custodian checks the certificate and chooses **Activate key**. For a key without a certificate, it’s whoever made the key |
| **Email** | If it’s on, everybody who can confirm a policy gets one when it waits. Every administrator gets another when it’s confirmed. **Nobody gets one about a key that waits,** so whoever loads the certificate has to ask the other custodian |
| **Overview and menu** | Whoever can be the second person sees what waits on the **Overview**, and a number next to **Policies** or **Keys** in the menu. Whoever proposed the policy, or got the key ready, doesn’t |
| **Audit log** | `policy.proposed`, `policy.created` with `proposed_by`, and `policy.proposal_removed` |

![A policy that waits for a second administrator](images/policies-waiting.png)

*Figure 3. A policy that waits for a second administrator*

![The Overview of somebody who can be the second person](images/overview-second-person.png)

*Figure 4. The Overview of somebody who can be the second person*

**What it costs a small team:** you need at least two people who can make policies, and two key custodians, all the time. If one is on leave, a new policy or a new certificate waits until they’re back. Only these two things wait. Uploads, approvals and signing go on as before, and **disabling a key never needs a second person.** **Users** says so if there aren’t enough people.

**What it doesn’t do:** it doesn’t cover who has which role, API tokens, release windows for offline keys, or how long files are kept. Brigalow can’t tell that two accounts belong to one person, and an administrator can give somebody a role. Keep the emails on, so that the others hear about it.

To turn it on, on Azure:

1.  Finish the installation first. Its steps use one account for all of this.
2.  Check on **Users** that there are two of each.
3.  Add `--second-person on` to `$W/app-command`, then run `source "$W/app-command"`.
4.  Propose a policy with a name such as `try-two-people`, and check that **you** can’t confirm it. Then remove it.

**If nobody else can confirm and it can’t wait,** whoever runs the server can use `--second-person off`, and turn it on again afterwards. The audit log and your SIEM record both, as `settings.changed`. A policy that’s waiting already still needs the second person, so remove it and make it again.

**With Docker or Helm,** put this in `config.toml`:

``` toml
[changes]
second_person = true
```

## 1.5 A protective marking

An Australian Government organisation can show its marking on everything people see in Brigalow. There’s none unless you choose one.

| Choose               | People see          |
|----------------------|---------------------|
| `unofficial`         | UNOFFICIAL          |
| `official`           | OFFICIAL            |
| `official-sensitive` | OFFICIAL: Sensitive |
| `protected`          | PROTECTED           |

![The marking at the top and bottom of a page](images/marked.png)

*Figure 5. The marking at the top and bottom of a page*

**Where it is:**

- at the top and bottom of every page that people see after they’ve signed in, and of the messages that name a file or a person
- at the top and bottom of every sheet when somebody prints a page from Chrome or Edge, in a version from 2025 or later. Other browsers print it once at the top and once at the end. **Leave Margins on Default when you print.** With None, some sheets have no marking
- in a last column, **Protective marking**, in every spreadsheet you download from Brigalow’s pages: signed files, people, the audit log, and a folder’s report.

**Where it isn’t:**

- **Emails.** The Australian Government has its own exact format for those, the Email Protective Marking Standard, and the ISM says that tools mustn’t add a marking to an email by themselves (ism-0271). Brigalow’s emails have file names, ticket numbers and reasons in them. If that needs a marking, leave email off, or ask whoever runs your mail gateway
- the sign-in pages, and short messages with nothing of yours in them, such as a page that can’t be found
- what the PowerShell tools save on a computer: `Signing results.csv`, the signing report and the readiness report
- signed files, the audit log as `.jsonl`, the block list for App Control, what goes to your SIEM, and the API’s answers. Those have to stay exactly as they are.

**You decide which marking is right.** It’s the same one everywhere, so choose the highest that applies to anything in Brigalow. It doesn’t change who can see what. **It doesn’t mean that Brigalow or your site is approved for information at that level:** your organisation’s authorising officer decides that.

To add one on Azure, put `--marking official-sensitive` in `$W/app-command`, then run `source "$W/app-command"`. To take it away, use `--marking off`. The audit log records both, as `settings.changed`.

**With Docker or Helm,** put this in `config.toml`:

``` toml
[information]
marking = "official-sensitive"
```

## 1.6 When a file needs two approvals

A second approver is only worth having if both people are still approvers when the file is signed. The first may have approved it days ago, and Brigalow can’t ask your sign-in about someone who isn’t there. So when the last approval comes, it checks what it knows about everyone who approved earlier.

**An earlier approval stops counting if that person:**

- has been blocked
- wasn’t an approver the last time they signed in, or tried to, and hasn’t been given the role on the **Users** page
- left the directory group that the policy names, by their last sign-in
- hasn’t been confirmed by your sign-in in the last 12 hours.

The new approval is still saved. The file goes on waiting, and any approver who hasn’t approved it yet can give the approval that’s missing. So can the first person, if they’re still an approver: the file is back on their **Approvals** page, and if email is on, they get one about it. A file from a folder is part of that folder’s daily email instead. Signing in to Brigalow for any reason starts their 12 hours again, so people who use it every day rarely notice.

The first three are checked once more just before the file is signed. If someone has been blocked, has lost the role or has left the group by then, it isn’t signed, and the author uploads it again.

**If an approved file had to wait for the timestamp or signing service,** all four are checked again before it’s signed, however many approvals your policy needs. If too few are left, it goes back to the reviewers by itself, and nobody has to upload it again. After an outage that lasts the night, expect to approve some files a second time.

**The morning after, reviewers see this:**

- One email for each of them, or a few if there are hundreds of files. It lists the first 30 and counts the rest. Files from a folder are one line for the whole folder.
- On **Approvals**, **Approved before by**, with the name, and **The file hasn’t changed**. Read what you haven’t read yourself all the same. The approval that counts will be yours.
- **They’ve sent a newer one since,** if the author sent a correction meanwhile. Approve the correction and reject the old one.

Builds that were waiting end with **needs a reviewer**, and collect the file on their next run once it’s approved.

![Someone asked to approve a file again. The page says how many approvals it has, and why they’re needed again](images/asked-again.png)

*Figure 6. Someone asked to approve a file again. The page says how many approvals it has, and why they’re needed again*

|  |  |
|----|----|
| Who it’s for | Organisations whose review policy needs two or more approvals. With one, it only matters for files that had to wait for a service |
| Settings | None. It’s always on, and the 12 hours can’t be changed |
| Where you see it | On the file’s page, beside **No longer counts**. In the audit log, as **Stopped counting an approval**, with the reason |

> **Warning:** **What it doesn’t guarantee.** If someone is only taken out of the group in Entra ID, and hasn’t tried to sign in since, an approval they’ve already given can count for up to 12 hours after they last signed in. **Block them in Brigalow and it stops counting straight away.** SOP 3 has the steps.

**Anyone who approved it can still reject it,** until the last approval comes. That’s true whether they’ve just noticed something or they’ve been asked to approve it again. They open the file, choose **Reject this script** and say why.

- **The file is rejected at once,** even if someone else has approved it. Nobody can approve it after that, and the author uploads a corrected one.
- **Their first decision is never rewritten.** The request’s page shows both: *Approved, but no longer counts*, and then *Rejected*, with the reason. The audit log says they rejected a request they’d approved earlier.
- **The author gets the usual email,** with the reason. Other approvers see it under **Recently decided** on **Approvals**.
- **Once it’s signed, it’s too late to reject.** Use **Stop this file** instead (SOP 4).

## 1.7 When an author takes a request back

Whoever uploaded a file can withdraw it until the last approval comes, with **Withdraw this script** on its page. It means a reviewer doesn’t have to reject something only because its author found a typing mistake.

|  |  |
|----|----|
| Who can | Only the person who uploaded it, signed in as themselves. Not administrators, not approvers, and not an API token or a build pipeline. To close somebody else’s request, an approver rejects it |
| When | While it’s waiting for a decision. If the last approval and a withdrawal come at the same moment, whichever is saved first counts, and the other person is told |
| What happens to it | It’s never signed. It moves from every approver’s list to **Recently decided**, marked **Withdrawn**. Approvals already given stay on its page, and no longer lead to anything |
| What’s kept | The file, for as long as your other unsigned files. The decisions, the time and the reason, for good, in the audit log |
| Email | None. The author did it themselves, and the approvers’ list is already right. A daily reminder no longer counts it |
| Folders and webhooks | A folder shows the file as **Withdrawn**, and doesn’t send it again unless it changes. `Send-ForSigning.ps1` lists it as **Rejected**, with a note that its author withdrew it, and the run ends with an error. A webhook gets `request.rejected`, the same as for a rejection |
| Settings | None. It’s always on, and a policy can’t turn it off |
| In the audit log | **Withdrew a request they’d sent** (`request.withdrawn`), with the reason |

**It isn’t a way to hide something.** A file that worried a reviewer is still there to open under **Scripts**, **All**, and the log says who withdrew it and when. If somebody keeps sending risky files and withdrawing them, look at the entries for `request.withdrawn` together.

## 1.8 What each role can do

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

The table is about roles for the whole organisation. With a role in one project, people can do the same for that project only, and the audit log stays closed to them (guide 15).

## 1.9 Rules nobody can get around

- Nobody can approve their own upload.
- Nobody can get Office macros, a program or an installer signed without a reviewer.
- Nobody can change their own access.
- Nobody can override a block.
- Key custodians can’t upload or approve, whatever other roles they have.

## 1.10 Keep duties apart

| Don’t give one person | Because |
|----|----|
| Administrator and key custodian | They could change who approves files and also control the keys |
| Azure **Owner** and key custodian, day to day | They could change the site and its keys. Use temporary access instead |
| Only one approver in total | Their own uploads could never be approved, and holidays would stop work |

Have at least two administrators and at least two approvers. If a file needs two approvals, have at least four approvers, so that two can be reached at night or when someone’s away. Decide now who may be given the role in an emergency, and write it down with their phone numbers. An administrator can’t change their own access, so a second one is the way back in.

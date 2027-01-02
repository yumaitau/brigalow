# How access works

## Two places roles come from

![How Entra ID groups become Brigalow roles](diagrams/entra-setup.png)

| Where | How it works | Good for |
|---|---|---|
| **Groups in Microsoft Entra ID** | People in the group get the role when they sign in. You change it in Entra ID | Organisations that already manage access with groups, reviews and joiner-leaver processes |
| **Brigalow's Users page** | An administrator ticks the role. It takes effect at the next sign-in | Small teams, and reviewers who change often |

You can use both. A person has every role they get from either place, so taking a role away means checking both.

**A role counts for every project, unless you give it in one project only.** Guide 15 says how to keep teams from seeing each other's files.

**Key custodian always comes from a group.** It controls the signing keys, so running the site never leads to the keys.

**Auditor and Project administrator are given on the Users page.** The Azure installation sets up four groups, and these two roles don't have one.

## Brigalow checks again before it matters

Someone stays signed in for up to an hour. If your organisation's sign-in hasn't confirmed them in the last five minutes, Brigalow asks it again before it saves any of these:

- approving or rejecting a file, or saying that a signed file is fine
- giving someone a role, or unblocking them
- adding a key, giving it a certificate or turning it on
- creating a policy or a signing window, or changing how long files are kept

Their browser goes to your sign-in page and comes straight back, usually without them doing anything. Then Brigalow saves what they chose. It needs no permission beyond the ones it was installed with, and there's nothing to set.

| What happens | What they see |
|---|---|
| They still have the role | *Checking that you still have access*, for a moment |
| They've lost it, such as by being taken out of a group | **Your access has changed.** Nothing is saved, and they're signed out everywhere else |
| Your sign-in can't be reached, or doesn't answer Brigalow | An error from your sign-in, or **Brigalow couldn't check your access**. Nothing is saved |
| They sign in with another account | **You signed in as someone else.** Nothing is saved |

**Some things never wait for this,** because in an emergency your sign-in may be what's broken: blocking someone, signing them out, stopping a file, disabling a key, and keeping every file for good.

**It has limits:**

- Microsoft can take a few minutes to notice that someone has left a group. To stop someone at once, block them in Brigalow.
- Until their session ends, someone who's lost a group role can still read what they could before. **Only sign them out** ends that.
- If your sign-in asks for a second factor every time, reviewers will be asked more often.
- Decisions through the API need a sign-in from the last five minutes too. The answer is 428 without one. The Azure CLI often reuses an older one, so decide on the website.
- The API's own routes for keys, policies and API tokens don't ask again, because the installation uses them before anyone can sign in to the website. They still need the right role. None of them gets an uploaded file past a reviewer. **Signing a fingerprint is different:** an administrator or project administrator can make a policy for it that needs no approval, and Brigalow never sees that file. Don't activate a key for fingerprints unless you need one.
- What someone sent waits for up to 15 minutes while they sign in. If they start again in another tab, only the latest one is kept.

## When nobody is using a page

| | |
|---|---|
| What it does | Locks a session that nobody has used for 15 minutes, and hides what's on the screen. A box on the page warns people two minutes before, or halfway if you chose less than four minutes. If they move the mouse, press a key or choose **Keep it open**, it says that the page stays open, and goes after a few seconds. It says that only once the server has agreed. Otherwise the page says **You're signed out**, and **Sign in** leads back to it |
| What counts as use | Moving the mouse, typing, scrolling, or opening a page. Somebody reading a long script stays signed in. A page that refreshes itself doesn't count, and nor does one that waits for a reviewer. **Sending a folder does count,** until its last file is sent, or it would stop after 15 minutes. So that page doesn't lock while it sends, for up to the hour. Ask people to lock their computer if they walk away |
| After that | Your sign-in service is asked for a full sign-in, even if it still remembers the browser, for 12 hours or until somebody signs out. **Somebody who knows how can take that request out of the address,** so lock the computer as well. Entra ID can send Brigalow the time of the last sign-in, which closes that: add `auth_time` as an optional claim of the ID token in the app registration |
| What's lost | Anything on a form that wasn't sent, apart from a reviewer's reason for a rejection |
| The longest | One hour from signing in, however much somebody uses it. What they were typing stays on the screen until they leave the page. A folder that's still being sent stops then, and carries on once they've signed in and chosen it again |
| Signing out | Also signs out of Entra ID. Other Microsoft sites in the same browser may sign the person out too |
| Addresses | The audit log has the network address of each request. Behind your own proxy or VPN, it's the address of that |

![Signing out goes on to your organisation's sign-in](images/signing-out.png){.part}

**A new site starts with this.** A site from before version 1.109 has none of it until you turn it on, and **Users** says so under **Check who has these roles**:

1. Tell people that signing out of Brigalow will sign them out of Microsoft in that browser.
2. Let Entra ID send people back to Brigalow afterwards. Without this, they end on Microsoft's own page:

   ```bash
   az ad app update --id "$APP" --public-client-redirect-uris "$B/auth/$ORG/entra/callback" "$B/orgs/$ORG/signed-out"
   ```

   `$APP` is the client ID in `entra.json`.
3. Add `--lock-after 15` to `$W/app-command`, then run `source "$W/app-command"`.
4. Sign in, leave the page alone, and check that it warns you after 13 minutes and locks after 15. Then open **Audit log**, open your own newest entry, and check that `network_address` is yours.

You can choose from 1 to 60 minutes. The ISM asks for 15 at most (ism-0428), so **Users** tells administrators if it's longer. To turn all of it off again, use `--lock-after off`.

**If you upgrade from a version between 1.109 and 1.118,** the **Folders** pages lock like every other page. In those versions they didn't lock or warn by themselves, though the server still ended the session, and using them didn't keep it open. There's nothing to set.

**With Docker or Helm,** put this in `config.toml`, and your provider's `end_session_endpoint` in `identity.json` as `logout_url`:

```toml
[session]
lock_after_minutes = 15

[client_address]
header = "x-forwarded-for"
proxies = 1
```

`proxies` is how many of your own servers pass the request on. Brigalow believes only what those wrote. **If nothing of yours is in front of Brigalow, leave `[client_address]` out,** because then anyone could write that header.

## Two people for policies and keys

Who can sign, and with what, is decided by two things: **policies** and **keys**. Normally one administrator can make a policy, and one key custodian can switch a key on. You can ask for a second person for both. It's off unless you choose it.

| | With the setting on |
|---|---|
| **A new policy** | It waits on the **Policies** page, under **Waiting for a second administrator**. Nothing can use it. Any administrator or project administrator except whoever proposed it can choose **Confirm policy**. Any of them can choose **Remove proposal** |
| **A key** | Whoever loaded its certificate can't activate it. Another key custodian checks the certificate and chooses **Activate key**. For a key without a certificate, it's whoever made the key |
| **Email** | If it's on, everybody who can confirm a policy gets one when it waits. Every administrator gets another when it's confirmed. **Nobody gets one about a key that waits,** so whoever loads the certificate has to ask the other custodian |
| **Overview and menu** | Whoever can be the second person sees what waits on the **Overview**, and a number next to **Policies** or **Keys** in the menu. Whoever proposed the policy, or got the key ready, doesn't |
| **Audit log** | `policy.proposed`, `policy.created` with `proposed_by`, and `policy.proposal_removed` |

![A policy that waits for a second administrator](images/policies-waiting.png)

![The Overview of somebody who can be the second person](images/overview-second-person.png)

**What it costs a small team:** you need at least two people who can make policies, and two key custodians, all the time. If one is on leave, a new policy or a new certificate waits until they're back. Only these two things wait. Uploads, approvals and signing go on as before, and **disabling a key never needs a second person.** **Users** says so if there aren't enough people.

**What it doesn't do:** it doesn't cover who has which role, API tokens, release windows for offline keys, or how long files are kept. Brigalow can't tell that two accounts belong to one person, and an administrator can give somebody a role. Keep the emails on, so that the others hear about it.

To turn it on, on Azure:

1. Finish the installation first. Its steps use one account for all of this.
2. Check on **Users** that there are two of each.
3. Add `--second-person on` to `$W/app-command`, then run `source "$W/app-command"`.
4. Propose a policy with a name such as `try-two-people`, and check that **you** can't confirm it. Then remove it.

**If nobody else can confirm and it can't wait,** whoever runs the server can use `--second-person off`, and turn it on again afterwards. The audit log and your SIEM record both, as `settings.changed`. A policy that's waiting already still needs the second person, so remove it and make it again.

**With Docker or Helm,** put this in `config.toml`:

```toml
[changes]
second_person = true
```

## A protective marking

An Australian Government organisation can show its marking on everything people see in Brigalow. There's none unless you choose one.

| Choose | People see |
|---|---|
| `unofficial` | UNOFFICIAL |
| `official` | OFFICIAL |
| `official-sensitive` | OFFICIAL: Sensitive |
| `protected` | PROTECTED |

![The marking at the top and bottom of a page](images/marked.png)

**Where it is:**

- at the top and bottom of every page that people see after they've signed in, and of the messages that name a file or a person
- at the top and bottom of every sheet when somebody prints a page from Chrome or Edge, in a version from 2025 or later. Other browsers print it once at the top and once at the end. **Leave Margins on Default when you print.** With None, some sheets have no marking
- in a last column, **Protective marking**, in every spreadsheet you download from Brigalow's pages: signed files, people, the audit log, and a folder's report.

**Where it isn't:**

- **Emails.** The Australian Government has its own exact format for those, the Email Protective Marking Standard, and the ISM says that tools mustn't add a marking to an email by themselves (ism-0271). Brigalow's emails have file names, ticket numbers and reasons in them. If that needs a marking, leave email off, or ask whoever runs your mail gateway
- the sign-in pages, and short messages with nothing of yours in them, such as a page that can't be found
- what the PowerShell tools save on a computer: `Signing results.csv`, the signing report and the readiness report
- signed files, the audit log as `.jsonl`, the block list for App Control, what goes to your SIEM, and the API's answers. Those have to stay exactly as they are.

**You decide which marking is right.** It's the same one everywhere, so choose the highest that applies to anything in Brigalow. It doesn't change who can see what. **It doesn't mean that Brigalow or your site is approved for information at that level:** your organisation's authorising officer decides that.

To add one on Azure, put `--marking official-sensitive` in `$W/app-command`, then run `source "$W/app-command"`. To take it away, use `--marking off`. The audit log records both, as `settings.changed`.

**With Docker or Helm,** put this in `config.toml`:

```toml
[information]
marking = "official-sensitive"
```

## When a file needs two approvals

A second approver is only worth having if both people are still approvers when the file is signed. The first may have approved it days ago, and Brigalow can't ask your sign-in about someone who isn't there. So when the last approval comes, it checks what it knows about everyone who approved earlier.

**An earlier approval stops counting if that person:**

- has been blocked
- wasn't an approver the last time they signed in, or tried to, and hasn't been given the role on the **Users** page
- left the directory group that the policy names, by their last sign-in
- hasn't been confirmed by your sign-in in the last 12 hours.

The new approval is still saved. The file goes on waiting, and any approver who hasn't approved it yet can give the approval that's missing. So can the first person, if they're still an approver: the file is back on their **Approvals** page, and if email is on, they get one about it. A file from a folder is part of that folder's daily email instead. Signing in to Brigalow for any reason starts their 12 hours again, so people who use it every day rarely notice.

The first three are checked once more just before the file is signed. If someone has been blocked, has lost the role or has left the group by then, it isn't signed, and the author uploads it again.

**If an approved file had to wait for the timestamp or signing service,** all four are checked again before it's signed, however many approvals your policy needs. If too few are left, it goes back to the reviewers by itself, and nobody has to upload it again. After an outage that lasts the night, expect to approve some files a second time.

**The morning after, reviewers see this:**

- One email for each of them, or a few if there are hundreds of files. It lists the first 30 and counts the rest. Files from a folder are one line for the whole folder.
- On **Approvals**, **Approved before by**, with the name, and **The file hasn't changed**. Read what you haven't read yourself all the same. The approval that counts will be yours.
- **They've sent a newer one since,** if the author sent a correction meanwhile. Approve the correction and reject the old one.

Builds that were waiting end with **needs a reviewer**, and collect the file on their next run once it's approved.

![Someone asked to approve a file again. The page says how many approvals it has, and why they're needed again](images/asked-again.png){.part}

| | |
|---|---|
| Who it's for | Organisations whose review policy needs two or more approvals. With one, it only matters for files that had to wait for a service |
| Settings | None. It's always on, and the 12 hours can't be changed |
| Where you see it | On the file's page, beside **No longer counts**. In the audit log, as **Stopped counting an approval**, with the reason |

::: warning
**What it doesn't guarantee.** If someone is only taken out of the group in Entra ID, and hasn't tried to sign in since, an approval they've already given can count for up to 12 hours after they last signed in. **Block them in Brigalow and it stops counting straight away.** SOP 3 has the steps.
:::

**Anyone who approved it can still reject it,** until the last approval comes. That's true whether they've just noticed something or they've been asked to approve it again. They open the file, choose **Reject this script** and say why.

- **The file is rejected at once,** even if someone else has approved it. Nobody can approve it after that, and the author uploads a corrected one.
- **Their first decision is never rewritten.** The request's page shows both: *Approved, but no longer counts*, and then *Rejected*, with the reason. The audit log says they rejected a request they'd approved earlier.
- **The author gets the usual email,** with the reason. Other approvers see it under **Recently decided** on **Approvals**.
- **Once it's signed, it's too late to reject.** Use **Stop this file** instead (SOP 4).

## When an author takes a request back

Whoever uploaded a file can withdraw it until the last approval comes, with **Withdraw this script** on its page. It means a reviewer doesn't have to reject something only because its author found a typing mistake.

| | |
|---|---|
| Who can | Only the person who uploaded it, signed in as themselves. Not administrators, not approvers, and not an API token or a build pipeline. To close somebody else's request, an approver rejects it |
| When | While it's waiting for a decision. If the last approval and a withdrawal come at the same moment, whichever is saved first counts, and the other person is told |
| What happens to it | It's never signed. It moves from every approver's list to **Recently decided**, marked **Withdrawn**. Approvals already given stay on its page, and no longer lead to anything |
| What's kept | The file, for as long as your other unsigned files. The decisions, the time and the reason, for good, in the audit log |
| Email | None. The author did it themselves, and the approvers' list is already right. A daily reminder no longer counts it |
| Folders and webhooks | A folder shows the file as **Withdrawn**, and doesn't send it again unless it changes. `Send-ForSigning.ps1` lists it as **Rejected**, with a note that its author withdrew it, and the run ends with an error. A webhook gets `request.rejected`, the same as for a rejection |
| Settings | None. It's always on, and a policy can't turn it off |
| In the audit log | **Withdrew a request they'd sent** (`request.withdrawn`), with the reason |

**It isn't a way to hide something.** A file that worried a reviewer is still there to open under **Scripts**, **All**, and the log says who withdrew it and when. If somebody keeps sending risky files and withdrawing them, look at the entries for `request.withdrawn` together.

## What each role can do

| | Submitter | Approver | Auditor | Project administrator | Administrator | Key custodian |
|---|---|---|---|---|---|---|
| Upload files | Yes | | | | | Never |
| Read all uploads | Own only | Yes | Yes | Yes | Yes | |
| Approve or reject | | Yes, not own | | | | Never |
| Create projects and policies | | | | Yes | Yes | |
| Manage people | | | | | Yes | |
| Read the audit log | | | Yes | | Yes | |
| Manage signing keys | | | | | | Yes |

"Never" means the restriction wins even if the person has another role that would allow it.

The table is about roles for the whole organisation. With a role in one project, people can do the same for that project only, and the audit log stays closed to them (guide 15).

## Rules nobody can get around

- Nobody can approve their own upload.
- Nobody can get Office macros, a program or an installer signed without a reviewer.
- Nobody can change their own access.
- Nobody can override a block.
- Key custodians can't upload or approve, whatever other roles they have.

## Keep duties apart

| Don't give one person | Because |
|---|---|
| Administrator and key custodian | They could change who approves files and also control the keys |
| Azure **Owner** and key custodian, day to day | They could change the site and its keys. Use temporary access instead |
| Only one approver in total | Their own uploads could never be approved, and holidays would stop work |

Have at least two administrators and at least two approvers. If a file needs two approvals, have at least four approvers, so that two can be reached at night or when someone's away. Decide now who may be given the role in an emergency, and write it down with their phone numbers. An administrator can't change their own access, so a second one is the way back in.

# Manage people

![Giving someone access](diagrams/guide-people.png)

![The Users page](images/users.png)

## Let someone new in

1. Send them Brigalow's address and ask them to sign in once. They'll see a page saying they don't have access yet.
2. Open **Users**. They're under **Waiting for access**.
3. Choose their name.
4. Tick the roles they need.
5. If they're a submitter, untick any type of file they shouldn't upload. All are ticked to start with, including Office files and programs if you've turned those on.
6. Choose **Save access**, then ask them to sign in again.

If you use groups, add them to the right group before they first sign in and they won't need any of this.

## Change someone's roles

![One person's access. Roles from groups have a padlock, and roles given here have a tick box](images/user.png)

1. Open **Users** and choose their name.
2. Look at which kind of role it is:
   - **A tick box** means it was given in Brigalow. Tick or untick it, then choose **Save access**.
   - **A padlock** means it comes from a group. Choose the link to the group, choose **Members**, and add or remove them there. Then come back and choose **Only sign them out**.
3. They're signed out, and the change applies when they sign in again.

::: note
After taking away a group role, check their page once they've signed in again. If the role now has a tick box, it was given in Brigalow too. Untick it and save.
:::

## Block someone

![A blocked person](images/user-blocked.png)

1. Open their page.
2. Under **Remove or pause access**, choose the red **Block** button.

They're signed out straight away and can't get back in, even if a group still gives them a role. API tokens they made stop working. What they did stays in the audit log.

To let them back in, choose **Unblock**. Tokens they made before stay off, so they'll need new ones.

**If they look after signed files, their page says how many.** Hand those to somebody else, as below.

## Hand over somebody's files

Every signed file has an owner, who hears when it's stopped, turns up on a threat list or needs a reviewer. At first that's whoever sent it. When people leave or change jobs, give their files to somebody else. Nobody has to send anything again. You need the **Administrator** role.

![Somebody who has left still looks after files](images/user-owns.png){.part}

| To hand over | Do this |
|---|---|
| Everything one person has | Open their page on **Users**. Near the bottom, choose the **New owner**, then **Hand over** |
| Only some files | Open **Signed files**, choose **Hand files over**, and tick them. Choose the **New owner** under the list, then **Hand over**. It works for one page of the list at a time |
| One file | Open its page. Under **Who looks after it**, choose **Hand it to somebody else** |

![Choosing files to hand over](images/signed-hand-over.png)

- **The new owner has to be able to open the files already.** That's an approver, a project administrator or an administrator. Somebody who only uploads can open nothing but their own uploads, so they can only be given those. An auditor can't be an owner, because they change nothing in Brigalow. If the right person only uploads, have them send the files once themselves (SOP 28).
- **They get one email,** however many files there are. You don't get one if you give files to yourself.
- **Who uploaded a file and who approved it never changes.** The audit log has an entry for each file, with the old and the new owner.
- **Owning a file doesn't stop anybody from approving its next version.** The rule is that nobody approves what they uploaded themselves. An owner who didn't write the new version reads it as independently as anyone, and knows best what it should do. If they did upload it, somebody else has to approve it, as always.
- **An owner can stop a file,** just as whoever uploaded it can. Stopping only ever takes something away. If somebody else looks after a copy of the same file, only an administrator can stop it.
- **If it's interrupted,** such as by a restart, the files that were already handed over stay that way, and the new owner gets an email about those. Do it again for the rest. They get another email then.

**A file from a build or an API token has no owner,** because there's no person who sent it. Brigalow says **No owner** instead of guessing, such as by naming whoever made the token. Choose somebody if the file matters.

**To find files that nobody can answer for,** open **Signed files**, choose **Filter** and type `none` under **Owner**. That's every file with no owner, and every file whose owner is blocked or can't open it any more. You can also type part of a name or email address, or `me`.

## When someone's name or address changes

Brigalow knows people by their permanent ID in your sign-in service. So when somebody marries, or gets a new address, nothing they've done is lost, and neither are their roles. Nobody has to do anything.

| | |
|---|---|
| What people see | The new name everywhere, from their next sign-in. That includes files they approved years ago |
| Where the old name is | In the **Audit log**, as **Signed in with a new name or address**, with what it was before |
| Finding what they did | Search the audit log for either name. **Signed files**, **Scripts** and **Users** know only the new one |
| Settings | None. It's always on. Changes from before version 1.94 aren't recorded |

**If a leaver's address is given to somebody new,** the new person gets none of the leaver's roles, files or approvals, because their ID is different. Brigalow doesn't send the leaver's emails any more either, or the new person would read about files that aren't theirs. If that was a mistake, and the first person signs in again within a week, they get the ones that still matter. If the leaver still has a role, **Users** says so. Block them (SOP 3):

![Users, when something about the roles needs attention](images/users-check.png){.part}

**If somebody comes back,** look at their page in **Users**:

- **Your sign-in service still had their old account.** They're the same person here. If you blocked them, choose **Unblock**. Then check their roles, because any that were given in Brigalow are still there.
- **They have a new account.** They're a new person here, with only the roles their groups give them, and they can't see what they uploaded before. An auditor or administrator still can. Their old account stays on the list, so block it.

## Why you can't change your own page

![An administrator's own page](images/user-yourself.png)

This stops an administrator giving themselves more power, or locking themselves out by mistake. Ask another administrator.

# Signing policies

A policy is a rule for one kind of signing: which key to use, who may ask, who has to approve, and whether a timestamp is needed. The script portal uses two, and can have more rules for Office files and programs.

| Policy | Used for | Approval |
|---|---|---|
| **Automatic** | Scripts that pass every check | None |
| **Review** | Scripts the checks send to a person, and every Office file, program and installer that isn't blocked | One or more approvers |
| **For Office macros** (optional) | Every Office file that isn't blocked, in place of the review policy | One or more approvers |
| **For programs** (optional) | Every program and installer that isn't blocked, in place of the review policy | One or more approvers |

![The Policies page](images/policies.png)

**If uploads need a policy that isn't there,** this page says so at the top, and names it. Until it's fixed, files that would use it end as **Couldn't finish**. Either create it with exactly that name, including capitals, or have whoever runs Brigalow correct the setting that the page names and run the app command again. If there's already a policy with that name, but it has no approvers or isn't for uploads, the page says that too. A policy can't be changed, so make another with a new name.

![Only the capital letter is wrong here](images/policies-missing.png){.part}

## Choose what gets signed without a person

Brigalow can sign the simplest scripts by itself. You choose how far that goes:

| Setting | Signed without a person | Choose it if |
|---|---|---|
| **`nothing`** | Nothing. Someone reads every script | You want two people behind every signature. The setup steps start a new site this way |
| **`plain`** | Scripts that only read, calculate or print | You want harmless scripts signed in minutes |
| **`reports`** | Those, and everyday Windows reports, such as *list the stopped services* | Your reviewers mostly see harmless reports, and have started waving them through |

Office files, programs and installers always need a person. Dangerous files are always blocked.

::: note
**We recommend starting with `nothing`,** so a person reads every script. The setup steps in the *Azure Deployment Guide* do that for you. If nobody ever set it, a site uses `plain`. Move to `plain` once someone outside your team has tested Brigalow's security, or your security team has accepted the risk in writing. The cost is that harmless scripts wait for a reviewer too.
:::

**With `plain` or `reports`, some signed scripts have been checked but never read.** The check sends anything it can't follow to a person, and we test it with every trick we know. Someone determined on the inside could still find a new one. If you can't accept that, choose `nothing`.

**With `reports`, the usual sandbox can't try the extra commands,** because it runs Linux. Only the code review rules check them. There are 40, such as `Get-Service` and `Get-ADUser`, and they can't reach another computer or domain, use another account or show a password. A signed report can read more about your computers and people than before, but it can only print it.

**There's also a Windows sandbox, which is off to begin with.** It tries scripts on Windows when the Linux one can't, or when a person has to read them. If you use `plain`, a script that only reads Windows details can then be signed once it's been tried there, with no person reading it. Active Directory commands still need a person, because the sandbox isn't in a domain. Reviewers also see every command a script ran, with what it was really given:

![What a script ran on Windows, for its reviewer](images/review-windows.png)

SOP 23 turns it on. `docs/decisions/0016-windows-sandbox.md` says what it can't see.

Your Azure operator changes this with SOP 22. **Agree it with your security team first,** and write down who decided. `docs/decisions/0010-without-review.md` has the details.

![A harmless script, waiting because this organisation reads everything](images/review-by-choice.png)

## Need more people for programs or macros

You may want one reviewer for a script and two for a program. People can still upload everything to the same place: each file gets the rule for what it is.

1. Create a policy for uploads with the rule you want, such as `programs-review` with 2 approvers. The next section has the steps.
2. Ask whoever runs the server to put its name in the settings (SOP 7). On Azure, that's `--program-policy`, or `--macro-policy` for Office files. Without Azure, it's `program_policy` or `macro_policy` in `config.toml`. One policy can do both.
3. Open **Policies** again. The new one says **In use for programs**, and the review policy says **except programs**.
4. Upload a program. Its page says how many approvals it needs, and who can give them.

![Programs have a policy of their own](images/policies-by-kind.png)

- **Without these settings, nothing is different.** Everything a person has to approve uses the review policy.
- **Files that were already waiting for a reviewer keep the rule they had,** whichever way you change it. One that was still being checked gets the new one. To put one under the new rule, reject it and have it sent again.
- **Another name doesn't get a file an easier rule.** Brigalow looks inside each file, and refuses one that isn't what its name says.
- **In a folder, each file has its own rule.** A script may be signed while a workbook beside it waits for a second person. Programs can't be sent in a folder, as before.
- **A mistake only stops that kind.** If the policy isn't there, has no approvers, is for something else or has a key that's off, programs can't be signed, and scripts still can. **Policies** says which. Files sent meanwhile end as **Couldn't finish**, or wait and can't be signed, so they have to be sent again once it's fixed. They never fall back to the easier rule.
- **Afterwards too:** the people that a program's policy names can stop it once it's signed. Reviewers of other files can't, unless they uploaded it or are administrators.
- **When you replace the signing key,** make new ones of these too. SOP 8 has the steps.
- **It's one rule for each kind.** There isn't one for each team, or for what the checks found.

Administrators and project administrators can make policies. Only whoever runs the server can say what they're for, and the audit log records that the next time it starts.

## Create a policy

1. Open **Policies** and choose **Create a policy**.
2. Give it a name. Adding the month helps, such as `scripts-review-2027-02`.
3. Choose the key. A key made for uploaded files gives you a policy for uploaded files.
4. Choose the rest, using the table below.
5. Check everything, because you can't change it later. Then choose **Create policy** (or **Propose policy**, if your site asks for a second person).
6. The page says whether uploads use it already, as on a new site. If they don't yet, ask whoever runs the server to switch to the new policy. SOP 7 in the *Standard Operating Procedures* has the steps. Nothing changes until they do.

| Setting | Our advice |
|---|---|
| **Timestamp** | Required, once you've set up a timestamp service. Without one, signatures stop working when the certificate ends |
| **Hash in signatures** | SHA-256, unless your security team asks for another. See below |
| **Who approves requests** | Anyone with the Approver role, so you manage reviewers on the **Users** page. You can also name particular people, or one or more directory groups. People in a named group still need the Approver role too |
| **How many must approve** | 1 to start. Use 2 if what you sign reaches important systems. The number applies to every kind of file that uses the policy. Programs and Office files can have one of their own |
| **Hours they have to decide** | 168, which is a week and the longest allowed |
| **Only these pipelines** | Leave it empty for uploaded files. Section 12 covers pipelines |
| **Key for build records** | Only there if somebody has made a key for that. Leave it on None, unless you want a signed record of each build that sends a file |
| **People and API tokens can use this policy too** | Beside that key. Keep it ticked if anybody uploads files themselves. Theirs are signed without a build record. Without the tick, they're refused |

One rejection always stops a request, however many people must approve.

## Use directory groups as approvers

A policy can ask for people in one or more directory groups, such as a security team for programs and another team for scripts. You manage who's in the group in your directory, and Brigalow hears about it when they sign in.

**Who can do this:** administrators, and project administrators in the projects they manage.

1. Open **Policies** and choose **Create a policy**.
2. Choose the key, timestamp and hash as usual.
3. Under **Who approves requests**, choose **People in these directory groups**.
4. Tick the groups you want. The ones that give the Approver role in your sign-in settings are there already. Type any others under **Other directory group IDs or names**, **one on each line.** A comma can be part of a name, such as `CN=Reviewers,OU=Groups,DC=corp`. For Microsoft Entra ID, use the group's object ID.
5. If your organisation has more than one sign-in service, choose which one the groups you typed are from. Two services can each have a group with the same name, and only the one you choose counts.
6. Set **How many must approve** and **Hours they have to decide**. Several approvals can come from one group.
7. Choose **Create policy**, or **Propose policy** if a second administrator has to confirm it.
8. **Ask everybody in the group to sign out and in again.** Brigalow only keeps the groups that a policy names, so it doesn't know yet who's in this one. Until they've signed in again, they don't count, get no email and can't approve.
9. Once the server's settings name the new policy for uploads, look at **Users**. If a policy that files use has a group where nobody can approve, or fewer people than it needs, it says so at the top.

![Choosing who approves. The groups that are set up already are there to tick](images/policy-groups.png){.part}

**Settings, defaults and limits:**

- There's nothing to turn on. Unless you choose a group, **Who approves requests** is **Anyone with the Approver role**, as before.
- A policy can have up to 32 groups, and a group's ID or name can have up to 256 characters.
- If policies name more than 200 groups that one person is in, Brigalow keeps none of theirs, and says so in the server's log. Their roles stay as they are.
- Through the API (`POST /v1/orgs/{org}/projects/{project}/policies`), a group in `approval.approvers` is `group:` and then the sign-in service's issuer and the group, as JSON. In the JSON of the request, that's `"group:[\"https://login.microsoftonline.com/TENANT-ID/v2.0\",\"GROUP-ID\"]"`. The issuer has to be exactly the one in the server's settings. A group from any other service is refused with 422.

**What it does:**

- **Being in a group never gives anybody the Approver role.** They need it as well, in the policy's project or for the whole organisation. It can come from a group in your sign-in settings or from **Users**. Key custodians and whoever sent the file still can't approve it.
- **Emails go to the same people,** and only they can stop a signed file as its reviewers. Administrators, whoever sent the file and whoever looks after it can stop it as before.
- **Brigalow hears that somebody has left a group when they next sign in.** An approval they already gave can count for up to 12 hours after their last sign-in, like any other. To end it at once, block them on **Users**. After they've signed in without the group, their approval of a waiting file stops counting, and the **Audit log** says that they left the approver group.
- **What's kept:** for each person, only the groups that a policy names, or a proposed policy. Nobody's other groups are kept. They're replaced at each sign-in, and cleared when you block somebody. No page lists them.

**What to do when it goes wrong:**

| Problem | What to check and do |
|---|---|
| The group's members can't approve | Have they signed in since the policy was made, and do they have the **Approver** role on **Users**? If Entra ID only sends **Groups assigned to the application**, assign this group to the Brigalow app too. Only people who are in it directly count, and not through another group (*Azure Deployment Guide*, section 6). Then ask them to sign in again |
| Nobody in an Entra ID group can approve | Look at the group on **Policies**. Entra ID sends the object ID, not the name that people see. Make a new policy with the object ID, and switch to it (SOP 7) |
| Somebody presses **Approve**, and reads that they weren't in the group | Nothing was decided. If they should be in it, add them in your directory, and ask them to sign out and in again |
| You get the email **Nobody can approve this** | It names the group, and anybody who's named beside it. Give somebody in the group the Approver role, or add an approver to the group, and ask them to sign in again |
| **Users** says someone is in too many groups to list | Entra ID left their groups out, so none of them counts. Have it send only the groups that Brigalow needs (*Azure Deployment Guide*, section 6) |
| A group was typed wrong | A policy can't be changed. Make a new one with the right group, and switch to it (SOP 7) |
| A group is shown as from a sign-in service that isn't set up here | The service was taken out of the server's settings, or its issuer is different now. Nobody can approve for that group. Make a new policy (SOP 7) |

**When you upgrade to 1.123, or go back:**

- The upgrade adds a column for groups to the table of people. It stays empty until a policy names a group, and nothing else is different.
- While two versions run side by side, wait with the first policy that names a group until every server has 1.123.
- To go back to 1.122 or earlier, you need the copy of the database from before the upgrade (SOP 14).

## Choose another hash

A signature covers a fingerprint of the file, and the hash is how that fingerprint is worked out. **SHA-256 is approved today and works everywhere we've tried, so keep it unless your security team asks for another.** The ISM prefers SHA-384 or SHA-512, and its guidelines say that SHA-256 won't be approved beyond 2030.

- **What gets it:** scripts, formatting files, programs and installers. Office macros always get SHA-256, even under a policy with another hash, and the **Policies** page says so.
- **What it needs:** an RSA key in your own vault or HSM. An ECDSA key and Azure Artifact Signing only sign with SHA-256.
- **What we tried:** Windows, its `signtool` and both versions of PowerShell accept files with each of the three. **We haven't tried App Control or older versions of Windows,** so sign one of each kind of file and try it on your own computers first.
- **How to switch:** make a new automatic and a new review policy with the same hash, and a new one for programs if they have their own, then have whoever runs the server switch to them (SOP 7). Files that are signed already keep the signature they have, and it stays good.
- **You can't easily go back to a version before 1.115 after that.** SOP 14 says what it takes.

## Policies can't be edited

This is deliberate. Each signature records the policy that allowed it, so changing a policy would change history. To change a rule, create a new policy with a new name and switch to it.

## What the page says after you make a policy

- **A policy for uploaded files:** whether uploads use it already. If they don't, ask whoever runs the server to put its name in the settings. If the settings want approvers for that name and the policy has none, uploads can't use it, so make another one with a new name. If its key is offline, files are only signed while a release window is open. Outside one they fail, and have to be uploaded again.
- **Any other policy:** pipelines can use it straight away. If its key is offline, they can only use it while a release window is open.

**In lab mode** with a real HSM, a policy for uploaded files can't use the HSM's keys. The form leaves them out and says why. Lab mode is only for tests, so whoever runs the server has to change the mode to production.

# Signing keys and certificates

![The life of a signing key](diagrams/key-life.png)

Only a key custodian can move a key from one stage to the next:

| Stage | What it means |
|---|---|
| **Not active yet** | The key exists in the HSM, and Brigalow knows about it. It can't sign yet |
| **Issuer missing** | A certificate has been loaded, but this server doesn't know who issued it. Load it again with every other certificate you were sent. If that's all of them, the server needs your authority's root first |
| **Ready to activate** | Your authority's certificate has been loaded and matches the key |
| **Active** | It can sign |
| **Disabled** | It can never sign again, and people can't download files it signed |
| **Retired** | Closed. Kept so old records still make sense |

![The Keys page. One certificate ends soon, and another renews itself](images/keys.png)

A certificate that has ended or was revoked before anybody activated the key shows **Certificate expired** or **Certificate revoked** instead. The key can't be activated with it.

Administrators and auditors can open **Keys** too, but can't change anything there. From 60 days before a certificate ends, a number appears next to **Keys** in the menu. It goes once uploads use a new key.

On a new site, **Set up signing** at the top of **Keys** shows what's done and what's next, until files can be signed. The **Overview** names the step that's stopping you:

![What's left to do on a new site](images/setup-signing.png)

## What a signing certificate is, and who gives you one

{{signing-certificate: How it works}}

## Choose where the certificate comes from

{{signing-certificate: Choose where it comes from}}

## Give Brigalow the root first

{{signing-certificate: Give Brigalow the root first}}

## What to ask your authority for

{{signing-certificate: What to ask for}}

![The request, and what to say](images/certificate-request.png)

## If you run Microsoft's certificate authority

{{signing-certificate: If you run Microsoft's certificate authority}}

## If you buy a certificate

{{signing-certificate: If you buy one}}

## If the certificate doesn't load

{{signing-certificate: If something goes wrong}}

## Add a key

You need the Key custodian role.

1. On Azure, make the key first and add it to the server's settings (SOP 8, steps 3 and 4). With your own HSM, Brigalow makes the key for you.
2. Open **Keys** and choose **Add a key**. Choose the project. On Azure, enter the key's ID from the settings. Otherwise, choose what the key is for and leave the algorithm on RSA-3072.
3. Choose **Add key**. The key's own page opens.

4. Enter the name for the certificate, such as `CN=Example Code Signing, O=Example`, and choose **Create certificate request**. Choose **Download the request**, and send it to your certificate authority with the words on the page.
5. When the certificate comes back, choose the files under **Certificate files you were sent**, then **Load certificate**.
6. Check who it was issued to and when it ends. **You can't change it after the next step.** Then choose **Activate key**. If something looks odd, a yellow box says what:

   ![A certificate with another name than the one asked for](images/key-doubts.png)

   ![A key that's ready to activate, with its certificate below](images/key-next.png)

7. Give your Windows team the certificates under **For your computers**, on the same page. Guide 9 says how to send them out.

   ![The certificates that every computer needs](images/for-computers.png)

8. Ask an administrator to create a policy that uses the key.

A key for Azure Artifact Signing has no request to send. Choose **Get the certificate from Artifact Signing** instead of steps 4 and 5.

## When nothing can be signed

A box at the top of the **Overview**, **Keys** and **Policies** says so when a key that uploads need doesn't sign. Administrators, project administrators, key custodians and auditors see it. It's red, and it goes once uploads use a key that works.

| What it says | What it means | What to do |
|---|---|---|
| **The authority has revoked the signing certificate** | Brigalow has turned off the key. Nothing more is signed, and nobody can download what it signed | Ask the authority why first. If somebody could have misused the key, follow SOP 9. Then replace the key |
| **The signing key has been turned off** | Somebody disabled it. The same things stop | Replace the key |
| **The signing certificate has expired** | Nothing more is signed. People can still download what's signed already | Replace the key (SOP 8) |
| **Brigalow can't tell whether the signing certificate was revoked** | This one is yellow. Files wait for up to a day, and are signed once there's a list | Ask whoever runs Brigalow to look at the address in the box |

If only some policies are affected, the heading says that **some** files can't be signed. If it's only the one for programs or for Office macros, it says so. On **Keys**, an expired certificate has a box of its own.

People who upload see a shorter warning on **Scripts** and **Folders**. It tells them to wait before they upload, or, if files will only wait, that they can go on.

After a list comes back, the yellow box can stay for up to half an hour, until Brigalow looks again or signs a file.

## Renewing a certificate

Brigalow never puts a second certificate on a key that's in use. When a certificate is due to expire, you make a new key, get a certificate for it, and move the policies across. Start **two months** before it expires, because your certificate authority and your Windows team both need time.

On Azure, both keys can be connected at once, so nobody has to stop signing while you wait for the certificate. SOP 8 has the steps.

## Check whether your authority has revoked it

An authority can say that a certificate isn't good any more, for example because somebody reported that its key was misused. It puts the certificate on a list that it publishes. **Brigalow only looks at that list if you say where it is.**

1. Ask your authority for the web address of its list of revoked certificates (its *CRL*). It starts with `http://` or `https://`. An `ldap` address doesn't work. Microsoft's authority often has only that at first, so its administrator has to add a web address.
2. Check that Brigalow's network can reach it. If the list is on your own network, that's part of connecting the networks.
3. On Azure, add it to `$W/app-command`, then run `source "$W/app-command"`:

   ```bash
   --revocation-list http://pki.example.gov.au/issuing-ca.crl
   ```

   Use the option again for each list, up to eight. The list of the authority that issued your certificate is the one that's needed. The root's list is useful as well. With Docker or Helm, it's `[revocation]` in the configuration, with `lists = ["http://…"]`, and a full path to a file works too.

From then on:

| What the list says | What happens |
|---|---|
| The certificate isn't on it | Files are signed as usual |
| It's been revoked | It can't be activated. **If a key was using it, Brigalow turns the key off,** as a key custodian would in an emergency. Nothing more is signed with it, and nobody can download what it signed. The **Overview**, **Keys**, **Policies** and the key's page say why. Administrators and key custodians get an email, if email is on |
| There's no current list, or it's from another authority | Files that are ready wait for up to a day, and are signed once there's a list. Nobody has to approve them again. Files that a pipeline signs by their hash fail, and can be sent again |

**It takes a while to notice.** Brigalow fetches the list about once an hour, and your authority may only publish a new one each day or each week. If Brigalow can't get a new list, it goes on with the one it has until that runs out. So if you know that a key was misused, don't wait for the list: follow SOP 9.

**This can't be undone,** even if your authority takes the certificate off its list. You need a new key and a new certificate. The audit log has `key.certificate_revoked` and `key.disabled`, both by *system*. An older list that somebody puts in the way changes nothing.

::: warning
**Don't have an old certificate revoked just because it's been replaced.** People could no longer download files it signed. Let it run out instead (SOP 8).
:::

![The Overview after the certificate was revoked](images/overview-key-revoked.png)

![The key's page after its certificate was revoked](images/key-revoked.png){.part}

**It doesn't call back copies that people already have.** Windows can refuse those files, if your computers check for revoked certificates. It usually still accepts a file with a timestamp from before the date that the authority gives. Ask your Windows team.

Certificates from Azure Artifact Signing aren't checked. Microsoft looks after those, and they change each day.

## If a key might be compromised

The key can't be copied out of the HSM, but someone who took over the server could ask it to sign things. Follow SOP 9 straight away. In short: disable the key, find out what it signed, then decide whether to stop trusting the certificate.

# The audit log

![The audit log and its copies](diagrams/audit-chain.png)

These actions add an entry: sign-ins, uploads, results, decisions, downloads, stopped files, exports, build pipelines that were refused, and changes to access, keys, policies, projects, API tokens, how long files are kept and the server's rules. Someone who signs in but is blocked, or has no role yet, gets one too. So does an action that was refused, and a sign-in that couldn't be finished, once an hour for each person or address. **Opening a page doesn't.** Your sign-in service has its own log of sign-ins. Entries have the network address somebody used, if your site is set up for it (*When nobody is using a page*, in guide 1). For a program or installer, the upload's entry includes what the uploader said about where it came from. Entries can't be edited or deleted through Brigalow, and its database login isn't allowed to either.

![The Audit log page](images/audit-log.png)

## Find something

1. Open **Audit log**.
2. Type a person's name, a file's name or a ticket number, then choose **Search**.
3. To look at a period, choose **Filter**, set **From** and **To**, then choose **Show**. To see every date again, choose the dates above the list.
4. Choose **Decisions**, **Sign-ins and access** or another filter to narrow it down.
5. Choose **Entry** and its number to see everything that was stored.
6. To keep or hand over what you found, choose **Download for Excel**. It has every entry that matches your search, the dates and the filter, oldest first, not only the ones on the page. **Download as evidence** is always the whole log, because part of it can't be checked.

**Searching for a person finds more than what they did.** It also finds what happened to the files they sent, such as who approved or rejected each one, and changes to their access. The log records each download, and what was searched for.

## List what's been signed

Assessors often ask for this first. **Signed files** lists every file Brigalow has signed, who approved it, or that only the automatic checks did.

![Every signed file, and who approved it](images/signed-files.png)

1. Open **Scripts** and choose **Signed files** at the top.
2. Choose **Automatic checks only** for files nobody read before they were signed, or **Approved by a person** for the rest.
3. To look at a period, choose **Filter**, set **From** and **To**, then choose **Show**. To see every date again, choose the dates above the list. You can also search for a file's name, a ticket number, the person who uploaded it, or a pipeline's repository. If you have a copy from a computer, search for its SHA-256 from `Get-FileHash`. That finds the original or the signed copy, unless someone has changed the file since. Files signed for a build system aren't on this list.
4. Choose **Download for Excel** for everything the search found. It has the approvers' full names, the ticket number, what the checks found, when it was last checked again, and the fingerprint of each original. Near the end are the rules each file was signed under: **Policy**, **Approvals needed**, and **What was signed without a person then**, which says **Not known** for files from before version 1.85. Then **Downloaded by** has everybody who has downloaded the signed copy, and each build that did. After it comes **Approvers who got or lost the role within a week**. These five are empty for people who only upload. After those, **Checked by** has the version of Brigalow that checked the file, and a short code for its rules. It says **Not known** for files from before version 1.103, because Brigalow didn't keep that yet.

   The next seven columns are for files that a build sent: **Build system**, **Repository**, **Branch or tag**, **Commit**, **Environment**, **Workflow or pipeline** and **Run number**. The build system vouches for them. **Not known** means that it didn't say, or that Brigalow didn't keep it. They're empty for a file from a person or an API token. **Where it came from,** further to the left, is different: it's what somebody typed about a program. After those come five more: **Owner**, **Look at it again by (UTC)**, **Last answer**, **Answered by** and **Answered (UTC)**. The date is empty if nobody is asked about the file. If your organisation has a protective marking, its column is still the very last one.

**To check a few files at random,** open each one from the **Link** column. Its page says who uploaded it and who approved it, when, and what the checks found. **The rules it was signed under** has the policy, how many approvals that needed, and what Brigalow signed without a person on that day, even if the rules have changed since. You see that as an auditor, administrator or reviewer. Brigalow knows who uploaded a file, not who wrote it. For that, ask them, or look at the ticket.

![The rules a file was signed under](images/rules-then.png)

**Look at About the approval, if it's there.** It appears when an approver was given the role in Brigalow, or unblocked, in the week before, or lost it or was blocked in the week after. It says who changed it. An administrator could make a friend an approver for ten minutes, to get one file through. It's often fine, such as somebody's first week or last day, so ask before you conclude anything. **See every change to them** opens the rules that were changed on the server.

![Somebody was an approver for ten minutes](images/short-lived.png)

It only knows about roles that were given in Brigalow, and somebody may have the role from a group as well. **Roles that come from a group are changed in Entra ID,** so look in Entra ID's own audit log for who joined the approvers' group, and when.

**An older version still says `Valid` in Windows,** because its signature is still good. If a newer file with the same name has been signed for the same project, the older one's page says so and links to it. **The newest is the one that was sent last,** whatever order they were approved or signed in. Sending an old one again doesn't make it the newest, unless a newer one had been signed by then and somebody approved going back.

**A file marked Key turned off** was signed with a key that somebody has stopped since. That only happens in an emergency (SOP 9), so ask your security team before anyone uses it. When you replace a key as planned (SOP 8), the old one stays active and nothing is marked. In the spreadsheet, look at two more columns: **SHA-256 of the signed copy**, which is empty until somebody downloads it, and **A newer file with this name was signed**. To check every file on a server at once, see *Find out which files are current*, next.

![An older version's page](images/replaced.png)

Files stay on the list after Brigalow deletes its copies. People who only upload see their own files here.

**Brigalow checks these files again every day,** with its newest rules and list of malware. Each file's page says when, beside **Checked**. If a check couldn't finish, it says that instead, and Brigalow tries again within a day. Two labels can appear:

| Label | What it means | What to do |
|---|---|---|
| **Now blocked** | Something harmful was found after it was signed, a threat list named it, or a reviewer stopped it. Nobody can download it | SOP 17, straight away |
| **Needs a reviewer** | Brigalow signed it by itself, and its rules have changed. Today it would go to a person. People can still download it | Ask a reviewer who didn't upload it to read it. The *User Guide*, guide 5, has the steps |

**You can stop any signed file yourself.** Open its page and choose **Stop this file** at the bottom. Reviewers can too, and so can whoever uploaded it or looks after it. It stops every signed copy of the same file, and Brigalow won't sign that file again, so check that you have the right one. To stop copies that are already on computers, **Download the block list** and give it to your Windows team. It tells App Control to refuse exactly the files that are now blocked. SOP 4 has the steps, and what it can't do.

![Files that are now blocked, and the block list](images/signed-blocked.png)

New malware signatures arrive only when you rebuild the sandbox image (SOP 12). `docs/decisions/0011-checking-again.md` explains how it works.

To see what one key signed, open **Keys**, choose the key, then **See the files it signed**. The list covers files people upload. Signatures your build system asked for are in **Approvals** and the audit log.

## Explain the numbers for a month

A manager wants to know how signing is going, or whether there are enough reviewers. You need the **Administrator** or **Auditor** role.

1. Open **Scripts**, choose **Signed files**, then **Numbers for a period**.
2. Set **From** and **To** to the month, and choose **Show**. Without dates, it counts everything since the start.

![What became of every upload in a month](images/numbers.png)

Each upload is in exactly one row, so the rows add up to the number at the top. It goes by the day a file was **uploaded**. **Signed files** goes by the day it was **signed**, so the two can differ by a few at each end of a month.

| Row | What to tell a manager |
|---|---|
| **Signed by the checks alone** | The checks found nothing risky, so nobody read them. That's the time you saved. Which files that goes for is your organisation's choice (SOP 22) |
| **Signed after a person approved** | Somebody who didn't upload it said yes, and their name is kept |
| **Rejected by a person** | A reviewer said no and why. A corrected one counts again, as a new upload |
| **Blocked by the checks** | Something Brigalow never signs. It can be malware, or an old habit in a harmless script. **A high number doesn't prove an attack.** Look at a few before you say what it means |
| **Taken back** | The author changed their mind |
| **Not decided in time** | No reviewer answered before the request closed. More than a few means that you need more reviewers |
| **Couldn't finish** | A service was away, or a key was turned off. If it isn't close to zero, see *When something goes wrong* |
| **Waiting for a person now** and **Being checked or signed now** | Not finished. They move to another row later, so last month's numbers can still change a little |

**The work for reviewers** has how long decisions took, from the end of the checks. Half were quicker than the first number. The longest can be one file over a holiday. Under it is how many uploads each reviewer decided. If one person decides nearly everything, make somebody else an approver too. These numbers can't show how carefully anybody read a file, so don't use them to judge people.

**Are signed files still needed?** appears if you have owners asked about their files. **Overdue now** and **Due within two weeks** are how things stand today, whatever dates you chose. The third number is how often an owner said **Still needed** in the period. An overdue file can still be used, so this shows how well people keep up, not how much is wrong.

**An example you can adapt:** "In December, people and builds uploaded 327 files. 212 had nothing risky in them, and were signed at once. A person read and approved 74, and turned down 11. The checks stopped 19. Half of the decisions took under three and a half hours. Two requests closed with no answer, and two people do all the reviewing."

**What it leaves out:** files that Brigalow didn't accept at all, and hashes that a build system signs with a policy of its own. A file that was signed and stopped later still counts as signed. **Now blocked** on **Signed files** has those.

## See who approves whom

For auditors and administrators who want to know whether approvals mean something. Open **Scripts**, **Signed files**, then **Who approves whom**. It counts the files that were signed after a person approved them, in the last 90 days.

![Who approves whom](images/who-approves.png)

| Column | What it means |
|---|---|
| **Files** | How many of this author's files this reviewer approved |
| **And back** | How many of the reviewer's own files the author approved |
| **Quick** | How many were approved less than a minute after the checks had finished |

**These are numbers, not a verdict.** Two people in a small team approve each other's files because there's nobody else, and a three-line script takes seconds to read. Brigalow doesn't mark anybody, tell anybody or stop anything because of this. It's a reason to ask, when two people in a large team only ever approve each other, or when long files are approved quickly.

It has limits. **Quick** can't show somebody who approved in seconds a file that had waited for an hour. Files sent with an API token count for whoever made the token. A build's files are under the build, because Brigalow doesn't know who wrote them.

**If one approval isn't enough,** make a review policy that needs two, or that names who may approve (*Create a policy*, in guide 3).

## Find out which files are current

For whoever looks after a module or a shared folder of scripts, and needs to know which copies on a server are the newest signed ones. **Ask an auditor, a reviewer or an administrator for the spreadsheet in step 1.** Someone who only uploads sees only their own files, so theirs can say **Current** when a colleague has had a newer one signed.

1. Open **Scripts**, then **Signed files**. Clear the search, and choose **Download for Excel**. The list has to be complete, or a file that's fine looks like one Brigalow doesn't know.
2. Copy the spreadsheet and `Get-SigningReport.ps1` to a Windows computer that can open the folder. `docs/guides/signing-report.md` says how to get the script.
3. Run it with `-SignedFiles`:

   ```powershell
   .\Get-SigningReport.ps1 -Path \\files\scripts\Contoso.Tools -SignedFiles .\brigalow-signed-files.csv
   ```

4. Open the report, and look at **In Brigalow**:

   | It says | What it means | What to do |
   |---|---|---|
   | **Current** | It's the newest signed copy with that name | Nothing |
   | **Signed under another name** | It's a real signed copy of a file with a different name, which **About that** gives. Someone may have renamed it for convenience. They may also have had an old version signed again as something else, and given it the current one's name | Open its page with the **Link**, and check that it's what its name says |
   | **Replaced by a newer one** | It's a real signed copy, and **About that** says when a newer one was signed. That can be the earlier of the two times, if this one was approved later | Download the newer one and copy it over |
   | **Blocked since it was signed** | Someone stopped it, or something harmful was found. **About that** says why | Delete it, and follow SOP 4 |
   | **Signed with a key that was turned off** | Your organisation stopped the key in an emergency | Don't run it. Ask your security team what was wrong, then get it signed with the new key |
   | **Needs a reviewer** | Nobody read it before it was signed, and today a person would have to. It still works | Ask a reviewer to read it (*User Guide*, guide 5) |
   | **Not a signed copy from Brigalow** | It isn't signed, somebody else signed it, or it's changed since. **Result** says which | See the first column |

**To account for a pile of scripts at once,** put them in one folder and run the same command there. The report also has **Uploaded by**, **Approved by**, **Ticket or change number** and a **Link** to each file's page, where you can read what the checks found and any reason that was given. **Automatic checks only** means that no person approved it. A file that says **Not a signed copy from Brigalow** may have been changed since: search **Signed files** for its name, and compare it with that copy.

**A spreadsheet or report can be changed by anyone who has the file.** If somebody hands you one as proof, see *Check a spreadsheet somebody gave you*, below. The report from `Get-SigningReport.ps1` is made on a computer, not by Brigalow, so that way doesn't work for it. Run the script yourself instead.

It goes by names. Two different files with the same name in one project look like versions of each other, unless they came in folders and were in different places there. An Office file counts as changed as soon as someone saves it.

## Check a spreadsheet somebody gave you

For an auditor or administrator who's handed a list as proof, and wants to know that nobody has taken a line out or changed a name. It works for every `.csv` file that Brigalow makes: signed files, the audit log, users, and a folder's report.

1. Save the file as it was sent to you. **Don't open it in Excel and save it,** because that changes it.
2. Work out its fingerprint in PowerShell:

   ```powershell
   (Get-FileHash -Algorithm SHA256 -Path .\brigalow-signed-files.csv).Hash
   ```

3. Open **Audit log**, and search for the result. Capitals, spaces and colons don't matter, but it has to be complete. PowerShell cuts it short in a narrow window, which `.Hash` avoids.

![A spreadsheet that Brigalow made, found by its fingerprint](images/spreadsheet-made.png)

**If it finds "Made a spreadsheet",** the file is exactly what Brigalow made. The entry says who downloaded it and when. Check that too, because an old list can be genuine and out of date. The list has only what that person searched for, so ask them, or compare the number of lines with your own.

**If it finds nothing,** the file isn't exactly what Brigalow made. **That doesn't show that anybody changed what it says,** so don't accuse anybody. Opening it in Excel and saving it is enough, and spreadsheets from before version 1.101 aren't recorded. Ask for the file as it was downloaded. If they don't have it, download your own with the same search and compare the lines.

**If it finds "Downloaded a signed file",** that's the fingerprint of a script, not of a spreadsheet.

For a whole log that can be checked without Brigalow, use **Download as evidence** (*Give an assessor evidence*, below).

## Hand over one person's records

For a records request, a complaint, or someone who's left. SOP 25 has the steps.

## Prove who approved one file

For an auditor who has a file from a server and has to show who let it be signed. You need the **Auditor** role. This works after Brigalow has deleted its own copy, too.

1. On the server, work out the file's fingerprint in PowerShell, and check its signature:

   ```powershell
   Get-FileHash .\Restart-Spooler.ps1
   Get-AuthenticodeSignature .\Restart-Spooler.ps1 | Format-List Status, SignerCertificate, TimeStamperCertificate
   ```

   `Valid` means nobody has changed it since it was signed.
2. In Brigalow, open **Scripts**, then **Signed files**. Paste the fingerprint into the search box and choose **Search**. One result means that this exact file came from Brigalow.
3. Choose its name. The page says who uploaded it, who approved it and when, and what the checks found. Beside **Approved by**, **Brigalow's automatic checks. They found nothing risky.** means that no person approved it.
4. Choose **See who downloaded it**. The fingerprint there is the signed copy's, so it's the one from step 1. The one on the file's own page is the original's, before the signature was added, so it's different.
5. Open **Audit log** and search for the file's name. Choose **Entry** beside the approval to see it exactly as it was stored.
6. To show that the log hasn't been changed, get the evidence file and check it, as in the next section.

**If you start from a ticket number instead,** search **Signed files** for it. That finds every file sent with it. If there's nothing, or something's missing, search the **Audit log** for it as well: a build that only collected copies that were already signed is there, as **Downloaded a signed file**, with its ticket and run number. Builds that use `Send-ForSigning.ps1` from before version 1.90 don't give the ticket when they collect. For those, look at the run in the build system.

**If the search finds nothing,** the file was changed after it was signed, or something else signed it. It could also have been signed before Brigalow's database was restored from a backup. Your SIEM still has that:

```kusto
let id = toscalar(Brigalow_CL
  | where Action == "script.downloaded" and tostring(Details.signed_sha256) == tolower("<fingerprint>")
  | project Subject | take 1);
Brigalow_CL | where Subject == id | project TimeGenerated, ActorName, Action, Details | order by TimeGenerated asc
```

If that finds nothing either, look at who the certificate belongs to. If it's yours, tell your security team straight away (SOP 9).

Keep a picture of the file's page, the evidence file and the last entry's `EntryHash` from your SIEM together.

## Give an assessor evidence

![Giving an assessor evidence](diagrams/guide-audit.png)

1. Choose **Download as evidence**. This is the whole log, exactly as stored.
2. Clear the search, then choose **Download for Excel** for a copy that's easy to read. With a search, it has only what the search found.
3. Ask your security team for the last entry in the SIEM: its number and its `EntryHash`.
4. Send all three to the assessor, with the `brig` tool. Whoever runs your server can give you that. It's inside the Brigalow image.

The assessor checks the evidence file with the `brig` tool:

```bash
brig audit verify brigalow-audit.jsonl
```

It says how many entries it checked and when the file was made, then prints the last entry's number and hash. **Check that the time is when you downloaded it.** Every download ends with an entry about itself, so the tool warns you if that's missing. The entry with that number in the SIEM should have the same hash. If the SIEM has later entries from before the file was downloaded, some are missing from the end of the file.

## What that check proves, and what it doesn't

| Question | Does it answer it? |
|---|---|
| Was any entry changed? | Yes |
| Was any entry taken out of the middle, or moved? | Yes |
| Did someone who controls the database rewrite the whole log? | **No.** You need a second copy to compare with |
| Are entries missing from the end? | **Not for certain.** It shows when the file was made, and warns if the file doesn't end with its own download. Only a second copy proves it |

There are two ways to get that second copy:

| Set-up | Use |
|---|---|
| **Azure Key Vault** | The copy in Microsoft Sentinel or your other SIEM. Compare the last entry's number and `EntryHash` |
| **Your own HSM (PKCS#11)** | A signed checkpoint, made with `brigalow-audit checkpoint` and kept somewhere else |

`brigalow-audit` can also use a key in Azure Key Vault, but we've only tested that with a stand-in, and our Azure templates don't set it up. Connect a SIEM if you deploy on Azure.

# Connect your SIEM

A SIEM is where your security team watches for trouble across every system. Brigalow sends it a copy of every audit entry.

![How an entry reaches your SIEM](diagrams/guide-siem.png)

Brigalow sends entries in order, starting with the first one ever made. It only moves on when your SIEM accepts an entry. If the SIEM is down, it keeps trying and catches up later. An entry can arrive twice, but is never skipped. `Seq` is unique, so use it to remove repeats.

## Check it's working

![The Sentinel page](images/siem.png)

1. Choose **Sentinel**, **Splunk** or **SIEM** in the menu. The name depends on what's connected.
2. Look at the status.
3. If you're an administrator, choose **Send a test entry**.
4. Open **Find it in**, then copy the first search and run it in your SIEM. Your test entry has the action `siem.tested`. Microsoft Sentinel can take a few minutes to show it.

| Status | What it means | What to do |
|---|---|---|
| **Up to date** | Your SIEM has confirmed every entry | Nothing |
| **Sent** | Every entry has gone by syslog, which doesn't confirm arrival | Check at the other end now and then |
| **Catching up** | New entries are on their way | Nothing. It clears in a few seconds |
| **Not getting through** | Your SIEM isn't accepting entries | Read **What's wrong** and follow SOP 11 |

## What you can connect

| Kind | Confirms arrival? | Tested against |
|---|---|---|
| Microsoft Sentinel | Yes | A real Log Analytics workspace in Azure |
| Splunk | Yes | A local stand-in, not a real Splunk |
| HTTPS (anything that accepts JSON) | Yes | A local stand-in |
| Syslog over TLS (QRadar, ArcSight and others) | No | A local stand-in |

For Sentinel on Azure, add `--sentinel` when you deploy. The Azure deployment tool can't set up the others. If you run Brigalow on your own server, you can connect them in its settings file. `docs/guides/siem.md` in the repository says how.

## Alerts worth setting up

| Watch for | `Action` | Why |
|---|---|---|
| A file matched malware, or was blocked | `script.scanned`, with `Details.route` equal to `block` | Someone may have an infected file, or be testing the limits |
| Someone uploaded a program or installer | `script.uploaded`, where `Details.origin` isn't empty | Someone wants new software trusted. `Details.origin` is where they say it came from |
| A build sent a file from a branch you don't expect | `script.uploaded`, with `Details.build.ref` and `Details.build.repository` | `Details.build` is what the build system vouches for, and it has the commit too. It's missing for a person or an API token |
| Someone's access changed in Brigalow | starts with `access.` | New approvers and administrators matter |
| Someone signed in with a new name or address | `person.renamed` | Usually a marriage or a new address. Look closely if the new name is like an approver's or an administrator's. `Details.was` has the old one |
| Someone got or lost a role in one project | `access.projects_changed` | `Details.roles` and `Details.was` have each role with its project. A role from a group isn't there |
| Someone joined a Brigalow group | In Entra ID's own audit log, not Brigalow's | It gives them the same power, and Brigalow can't see it happen |
| A key changed | starts with `key.` | This should only happen when you've planned it |
| A policy was created | `policy.created` | It could lower the number of approvals. `Details.name` says which policy, and `Details.approvals` how many people have to approve. Look closely at a 0. If you ask for a second person, `Details.proposed_by` is the first one |
| Someone changed how long files are kept | `retention.changed` | You have 24 hours before anything is deleted |
| Someone changed how often owners are asked | `review.period_changed` | `Details.months` is empty if nobody is asked any more |
| A signed file got another owner | `script.owner_changed` | `Details.was` and `Details.owner` say who. Many at once usually means that somebody has left |
| An owner said that a file is still needed | `script.still_needed` | Nothing to worry about. `Details.reason` says why. The same few words for a hundred files in an hour are worth a question |
| A signed file turned up on a threat list | `threat.found_later` | It may already be on computers |
| A signed file is now blocked | `script.found_later`, with `Details.concern` equal to `harmful`, or `script.stopped` | It may already be on computers |
| An approval stopped counting | `approval.lapsed` | `Details.reason` says why: `blocked`, `no_role`, `left_group` or `not_confirmed`. The first three mean that someone who's been blocked, or has lost the role or left the policy's group, had approved a file |
| An approved file has to wait, because the timestamp or signing service is away, or nobody can tell whether the certificate was revoked | `request.waiting` | It's recorded once for each file, and `Details.reason` says why. Several within a few minutes mean that nothing is being signed |
| A timestamp service sent an answer that couldn't be trusted | `request.signed`, `request.failed` or `request.waiting`, where `Details.timestamp_untrusted` isn't empty | The service may have changed its certificate, or somebody may be changing its answers. Files may still be signed, with a timestamp from another service. See *When something goes wrong* |
| Your authority has revoked a signing certificate | `key.certificate_revoked` | Brigalow has turned the key off. Find out why straight away |
| A certificate was loaded, or a key can sign now | `key.certificate_imported`, `key.activated` | `Details.certificate` has the name, the issuer, the end date and the fingerprint. Nobody should do this without a ticket |
| An administrator decided that an entry a threat list took out doesn't block a file any more | `threat.cleared` | It has the list, the entry and the reason. Check with whoever runs the list |
| A reviewer took back a rejection | `approval.mistaken` | The file can be sent again unchanged, and somebody has to decide again. Usually the wrong file. Look closer if the same person approves it afterwards |
| A reviewer had signed files checked again | `script.asked_again` | Nothing to worry about. `Details.files` is how many. It changes no signature and no decision |
| An author withdrew a request | `request.withdrawn` | Usually a typing mistake. Several from one person in a day are worth a look, because they may be testing what gets through |
| The rules set on the server changed | `settings.changed`, with `Details.was` that isn't empty | Someone loosened what's signed without a person, changed which groups give roles or who's trusted to sign people in, or trusted another pipeline. Match it with a change you know about, even if it was put back a minute later |
| Brigalow moved to another copy of its database | `database.moved` | Only after a restore you know about. Everything after the entry in `Details.last_entry` is missing from Brigalow, and only the SIEM has it |
| Brigalow refused a request that had been changed | `request.failed`, with `Details.reason` equal to `record_changed` | Someone may have changed the database. Follow SOP 24 |
| A file used a particular technique | `script.scanned`, with the ATT&CK number in `Details.techniques` | For example, `T1685` is turning off security tools |
| No entries for a day | none | Brigalow or the feed may have stopped |

For Microsoft Sentinel, this search finds changes to keys, policies and access:

```kusto
Brigalow_CL
| where Action startswith "key." or Action startswith "access." or Action == "policy.created"
| project TimeGenerated, ActorName, Action, Subject, Details
```

# Email

Brigalow can email people from a Microsoft 365 mailbox when something needs them. It signs in as its own managed identity, so there's no password to look after.

![How a reviewer hears about a script](diagrams/mail-flow.png)

![The Email page](images/email.png)

## What it sends

| Who | When |
|---|---|
| Reviewers | A file needs their decision. Again after 24 hours, and 24 hours before it closes. Also if an approval stops counting, with who gave it |
| Whoever uploaded it | A reviewer approves or rejects it, or nobody decides in time |
| Administrators | Someone is waiting for access |
| Every administrator, including the one who did it | Someone is made an approver or administrator on the **Users** page. It says who by. Roles from groups are in Entra ID's log, not here |
| Every administrator, including whoever did it and the one it happened to | An administrator is blocked, or their role is taken away on the **Users** page. They hear even though they can't sign in any more. It's there because someone who has taken over an account may lock the others out first |
| Administrators | Nobody can approve a file. It says how many files wait in the same folder, and what you can do: give somebody the Approver role, or change a policy that names people who've left |
| Administrators | A signed file turns up on a threat list |
| Administrators | Someone chooses when old files will be deleted |
| Administrators | The audit log hasn't reached your SIEM for an hour, or a threat list hasn't updated for a day |
| Administrators, the file's owner, whoever uploaded it, and everybody who downloaded it | Somebody stops a signed file, or the daily check finds something harmful in it. Builds aren't people, so look at **See who downloaded it** for those. |
| The file's owner, and whoever uploaded or downloaded it | A signed file turns up on a threat list. They're asked not to run it for now, nor to delete it, because a list can be wrong. They get another email when the file can be used again |
| Administrators | A threat list takes out an entry that still blocks signed files. Somebody has to decide (SOP 17) |
| Administrators, reviewers who can read it, and the file's owner | A signed file that nobody read needs a reviewer. One message a day, however many there are |
| The file's owner | A signed file is due in two weeks, and again when it's due. One message for all the files that are due on the same day. Only if you have owners asked |
| Administrators | The same, for files that nobody can answer for: a build sent them, or their owner has left or can't open them any more |
| The new owner | An administrator hands files over. One message, however many there are |
| Administrators | Someone ends a hold on a file |
| Administrators | An API token stops working in 5 days, and again a day before. Ones made to last less than a week are left out |
| Administrators, including whoever did it | Somebody makes a signing policy or an API token. It says who, for which project, and for a policy, how many people have to approve. If nobody knows about it, block their account and tell your security team |
| Administrators and key custodians, including whoever did it | A key is activated, so it can sign. It says who did it, and which certificate it has. If nobody knows about it, turn the key off (SOP 9) |
| Administrators and key custodians | A signing certificate expires in 60, 30, 14, 7 or 1 days, or has expired. Certificates that renew themselves are left out |
| Administrators and key custodians | An active signing key is turned off or deleted where it's kept, such as in Azure Key Vault. It names the key and its project, and says what to do. Sent once while it stays off, including across a restart, and again if it's turned back on and off later. People who only have roles in projects never get it |

Several things for one person go in one email. It lists up to 30 of each kind, and says how many more there are. If something is dealt with before the email goes, it's left out.

## What nobody hears about

**Without email, nobody is told any of this.** That includes an administrator who locks out the others. Until it's set up:

1. Open the **Overview** each day. It shows whether anything stops files from being signed, certificates that are ending, and files, policies and keys that need someone.
2. In the **Audit log**, choose **Sign-ins and access** each week. It shows every change to someone's access, and who made it.

If Brigalow sends its log to your SIEM, an alert there does the second one for you (guide 6).

**With or without email, Brigalow can't see a change to an Entra ID group.** Someone who's added to the administrators' group gets that role when they next sign in, and Brigalow neither sends an email nor adds an entry to its log. Set up an alert in Entra ID for changes to those groups. The **Email** page says both of these too.

![The Email page before it's set up](images/email-none.png)

![An email to a reviewer](images/message.png)

## Check it's working

1. Choose **Email** in the menu.
2. Choose **Send me a test email**. It should arrive within two minutes.
3. Look for **Brigalow can't email everyone**. It lists people whose sign-in name isn't an email address, or belongs to somebody else now.

If the page says **Not getting through**, follow SOP 16.

![The Email page when something's wrong](images/email-failing.png)

## Why nobody can approve from an email

A reviewer has to look at the file, and an email doesn't show it. Mail systems also open links on their own to check them, so a link that approved something could be "clicked" by a machine.

# Threat lists

Threat lists come from organisations that track attackers, such as a national cyber security centre or an industry sharing group. Brigalow compares every upload with the lists you choose. It works with any feed that supports TAXII 2.1.

![How threat lists are used](diagrams/threat-flow.png)

![The Threat lists page](images/threats.png)

## Two kinds of list

| Kind | What's in it | What Brigalow does with it |
|---|---|---|
| **Indicators** | Harmful files, and addresses attackers use | Compares every upload with it. A match blocks the file, or sends it to a reviewer |
| **Techniques** | MITRE ATT&CK, a public list of how attackers work | Explains findings, with a link to read more. It never blocks anything |

Connect at least one list of indicators. With only ATT&CK, each file's page says that addresses weren't compared.

## What a file's page says

| It says | What it means |
|---|---|
| **No known indicators of compromise found** | Everything was compared, and nothing matched |
| **Indicators of compromise found** | Something matched. The page says what, and on which list |
| **No malware found, but addresses weren't compared** | No list of indicators was available |

![Something found. The page says what, and on which list](images/indicators-found.png)

## What happens to a match

| Brigalow finds | Result |
|---|---|
| The file itself is listed | Blocked |
| A listed domain, address or link in the file | Blocked, or sent to a reviewer if you choose that |
| A name under a listed domain | Sent to a reviewer |
| Something in a file that's already signed | Nobody can download it any more. Administrators are told, and so are its owner and whoever uploaded or downloaded it |

In a program or installer, Brigalow compares only full web addresses, such as `https://bad.example/file`. It can miss a domain or IP address on its own.

## What to look at

| On the page | What it means | What to do |
|---|---|---|
| A time under **Last updated** | The list loaded, and is checked for changes | Nothing |
| **Loading for the first time** | It hasn't finished yet. Until it does, files can be signed without it, and their pages say so | Wait a few minutes |
| A red box that says a list **can't update** | Brigalow is using its last copy | Read **What's wrong** and follow SOP 16 |
| **Signed files now on a threat list** | A list has named something in a file you've already signed | Follow SOP 17 straight away |
| **… has taken an entry out** | A list has withdrawn something it named before. The signed files it blocked stay blocked | Find out whether it was a mistake, then decide here (SOP 17) |

## When a list is wrong

Lists sometimes name something everyone uses. What to do depends on whether the list has noticed:

- **It has taken the entry out again.** New files are fine from then on. Signed files that it blocked stay blocked until an administrator decides, because an entry can also go when an attacker stops using an address. The **Threat lists** page has a box for each one, with a button.
- **It still has the entry.** Nobody can override that on the site. Your Azure operator adds the domain or address to the feed's `ignore` setting.

SOP 17 has the steps for both.

![An entry that a list has taken out](images/taken-out.png)

Comparing happens inside Brigalow. Nothing about your files is sent to whoever runs the list.

# Roll signing out to Windows

Getting files signed doesn't stop unsigned ones. Windows does that, once you turn it on. What you turn on depends on the kind of file:

| To stop unsigned or altered | Use |
|---|---|
| PowerShell scripts | `AllSigned`, set by Group Policy, and App Control as well |
| Programs, libraries and installers | App Control. Nothing else here does it |
| Office macros | Office's own settings, in guide 10 |

::: warning
**Windows doesn't check a program's signature by itself.** In our test without App Control, an unsigned program ran, and so did a signed one that we'd altered. If you sign programs, plan to use App Control.
:::

![Getting your certificate onto computers](diagrams/windows-setup.png)

![Turning on enforcement safely](diagrams/rollout.png)

## Before you start. Find out what you have

`Get-SigningReport.ps1` goes through a folder or file share and lists every script and Office file with macros, and whether each one is signed. It also lists files that Brigalow doesn't sign, such as `.bat` and `.vbs` files, and Access, Outlook, Visio, Project and Python files. It only reads files, and never changes or sends one. It's in the repository, in `scripts/windows`.

1. Use a computer that already has your signing certificate (step 1), signed in as someone who can read every folder. The file server itself is about three times faster.
2. In PowerShell, run it on your share. Use your own addresses:

   ```powershell
   .\Get-SigningReport.ps1 -Path \\files\scripts -BatchFolder D:\ToSign
   ```

   ![The report running on a file share](../proof/signing-report/report-console.png)

3. Open the report in Excel. It says what's wrong with each file and what to do.

   ![The report, sorted into columns](../proof/signing-report/report-grid.png)

4. Look at **Changed after signing** first. Someone edited those files after they were approved. Then decide about **Brigalow can't sign it** and **Not checked**. The note beside each file says what you can do. **App Control can't stop a `.bat` or `.cmd` file itself,** only the programs it starts.
5. Send the copies in `D:\ToSign` to Brigalow, one batch at a time. Each batch has up to 1,000 files, in the folders they came from. The *User Guide*, guide 12, shows how to send a folder.
6. Copy the signed files over the originals, then run the report again.

Leave out `-BatchFolder` if you only want the report. Add `-Programs` to check programs and installers too. `docs/guides/signing-report.md` in the repository explains every result.

## Step 1. Send out the certificates

| Certificate | Windows store |
|---|---|
| Your certificate authority's root | Trusted Root Certification Authorities |
| Any issuing authority between the two | Intermediate Certification Authorities |
| The script signing certificate | Trusted Publishers |

The same signing certificate covers scripts, macros, programs and installers. Use the *Local Computer* stores, not a single user's.

- **Group Policy:** Computer Configuration, Policies, Windows Settings, Security Settings, Public Key Policies. Right-click the store and choose **Import**.
- **Intune:** a *Trusted certificate* profile for the root and issuing certificates. Trusted Publishers needs a custom profile with the setting below.

```text
OMA-URI:   ./Device/Vendor/MSFT/RootCATrustedCertificates/TrustedPublisher/<thumbprint>/EncodedCertificate
Data type: String
Value:     the certificate in Base64, on one line
```

![The signing certificate under Trusted Publishers, in Group Policy](../proof/group-policy/gp-trusted-publishers.png)

Check one computer with a signed script:

```powershell
Get-AuthenticodeSignature .\Any-Signed-Script.ps1 | Format-List Status, SignerCertificate
```

It should say `Valid`, which means the root arrived:

![A signed script on Windows 11, with the root sent by Group Policy](../proof/group-policy/certificate-arrived.png)

Now run the script. If Windows asks whether to trust the publisher, the signing certificate isn't under *Trusted Publishers* on that computer yet. To check many computers at once, see *Find the computers that were missed*, below.

## Step 2. Sign what you already use

List your scripts before you turn anything on: login scripts, scheduled tasks, monitoring agents, deployment tools and anything in shared folders. Upload each one, or replace it. For a lot of them, see *Let someone send thousands of files* in guide 12.

App Control covers programs and installers too, so list those as well. Get the ones your own teams made signed (guide 11).

Software its maker has already signed doesn't need your signature, and Brigalow refuses it. If you trust the maker, add them to your App Control policy. For their scripts, add their certificate to Trusted Publishers as well.

## Step 3. Watch first

Turn on App Control in audit mode. Nothing is stopped, but Windows records what would have been. `docs/proof/app-control/README.md` in the repository shows how we built our test policy. Yours needs its own design, including the block rules Microsoft recommends.

- Look in Event Viewer under **Applications and Services Logs, Microsoft, Windows, AppLocker, MSI and Script**. Event 8028 is a script that wouldn't have passed. Windows Server Core doesn't have this log.
- Programs are recorded under **CodeIntegrity, Operational**. Event 3076 is one that would have been blocked. Once App Control is enforced, event 3077 is one that was.

![Event 3076. The program ran, but App Control would have blocked it](../proof/group-policy/event-3076.png)

![Event 8028, for a script](../proof/group-policy/event-8028.png)

Leave it on long enough to cover month-end and other occasional jobs.

## Step 4. Pilot

Choose a few computers whose owners will tell you quickly if something breaks. Put them in an organisational unit (OU) of their own in Active Directory, and link the policies to it, so the settings reach nobody else:

![Three policies linked to an OU called Pilot computers](../proof/group-policy/gp-pilot-computers.png)

For those computers:

1. Set the PowerShell execution policy to `AllSigned` with Group Policy, not on each computer. The setting is **Turn on Script Execution**, under Administrative Templates, Windows Components, Windows PowerShell. Choose **Allow only signed scripts**.
2. **If they have PowerShell 7, set that too.** It ignores the setting in step 1. See *PowerShell 7 needs its own setting*, below.
3. Switch App Control from audit to enforced.
4. If they open files from a file server, set that up too. See *Share signed files*, at the end of this guide.

![Turn on Script Execution, set to allow only signed scripts](../proof/group-policy/gp-script-execution.png){.part width=9.5cm}

To check that it's reached a computer, run `Get-ExecutionPolicy -List` there. **MachinePolicy** should say `AllSigned`:

![The policy has reached a Windows 11 computer](../proof/group-policy/policy-arrived.png)

**Why Group Policy matters.** Anyone can add `-ExecutionPolicy Bypass` to a command. In our tests, that got an unsigned script past `AllSigned` when the setting was made on the computer itself. When Group Policy made it, Windows refused the script.

**Why not `RemoteSigned`?** It lets unsigned scripts run unless Windows thinks they came from somewhere else, and it mostly goes by the download mark. Anyone can clear that. In our test, an unsigned script then ran.

If you use Azure Artifact Signing instead of your own key, use App Control only. Its certificate changes about once a day, which `AllSigned` can't follow.

This is what happened in our test:

| Someone tries to | With `AllSigned` by Group Policy | With App Control as well |
|---|---|---|
| Run an unsigned or altered script | Refused | Refused |
| Do that with `-ExecutionPolicy Bypass` | Refused | Refused |
| Pipe a script's text into PowerShell | **Runs, with full freedom** | Runs, but restricted |
| Run an unsigned or altered program | **Runs** | Blocked |
| Install an unsigned or altered installer | Not covered. `AllSigned` is only for scripts | Refused, with error 1625 |

![App Control stops an unsigned program](../proof/windows-lab/app-control-stops-unsigned.png)

::: note
We tested on Windows Server 2025 and Windows 11 Enterprise 25H2, and loaded the App Control policy on each computer ourselves. We haven't tested sending App Control out by Group Policy or Intune, so your pilot has to cover that.
:::

### PowerShell 7 needs its own setting

::: warning
**PowerShell 7 ignores the Windows PowerShell setting.** In our test on Windows 11, it ran unsigned and altered scripts until we set its own.
:::

1. On one computer with PowerShell 7, open **PowerShell 7** as an administrator. In it, run `InstallPSCorePolicyDefinitions.ps1` from `C:\Program Files\PowerShell\7`. This adds its settings to Group Policy. The script doesn't work in Windows PowerShell. If you keep your policy templates in a central store, copy them there.
2. In Group Policy, under Administrative Templates, **PowerShell Core**, open **Turn on Script Execution**. Choose **Use Windows PowerShell Policy setting**, so there's only one setting to look after.

   ![PowerShell 7's own setting, told to follow the usual one](../proof/group-policy/gp-powershell-7.png){.part width=9.5cm}

3. Add Microsoft's PowerShell certificates to *Trusted Publishers*. PowerShell 7's own files are signed, and `AllSigned` asks about their publisher too. `docs/proof/windows-11/README.md` in the repository has a script that collects them. Do this again when you update PowerShell 7.
4. Check with a signed script and an unsigned one.

![PowerShell 7.6 with its own policy. The signed script runs, and the unsigned one doesn't](../proof/windows-11/powershell-76.png)

**Use PowerShell 7.6, not 7.7.1.** With `AllSigned` on, 7.7.1 refused every script for ordinary users, signed or not. It says "AuthorizationManager check failed". This looks like a fault in that version, so check whether a newer one fixes it.

## Step 5. Widen it

Go group by group. Move on only when nothing that people need has been stopped.

**Keep a way back for one computer.** Before you widen it, try this on a pilot computer:

1. In Active Directory, move the computer to an OU that the policies aren't linked to.
2. On the computer, run `gpupdate /force`, then open a new PowerShell window.
3. Run `Get-ExecutionPolicy -List`. **MachinePolicy** should say `Undefined`.

App Control needs more than that. See *Take signing away again*.

### Find the computers that were missed

A computer that was off, or away from your network, may not have the policy yet. `Get-SigningReadiness.ps1` asks each one and lists what's missing. It's in the repository, in `scripts/windows`. It only reads settings, and changes nothing.

You need PowerShell remoting on the computers, and to be an administrator on them.

1. Get the script signed in Brigalow, if your own computer only runs signed scripts.
2. Put the computers' names in a text file, one on each line.
3. Find the signing certificate's thumbprint, on its **Details** tab.
4. Run it with your own thumbprint:

   ```powershell
   .\Get-SigningReadiness.ps1 -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 `
     -ComputerName (Get-Content .\computers.txt) -Csv .\readiness.csv
   ```

5. Open `readiness.csv` in Excel and sort it by **Ready**.

| Ready | What it means |
|---|---|
| **Yes** | It trusts the certificate and its root, and runs only signed scripts, in PowerShell 7 too if that's installed |
| **No** | **WhatToDo** says what's missing |
| **Unknown** | It didn't answer. Ask it again when it's on. **Don't count it as done** |

- **AppControl** says whether App Control is on, watching only or off. It doesn't decide whether a computer is ready, because scripts don't need it. For programs, it has to be **On**.
- **Without `-ComputerName`,** it looks at the computer it's on. That's for one you're standing at, or one without remoting.
- **The exit code** is 0 if every computer is ready, and 1 if any isn't or didn't answer.
- **It finds PowerShell 7 where its own installer puts it.** A copy from the Microsoft Store, or one that somebody unpacked, says `Not found`. So send PowerShell 7's policy to every computer, whatever the list says.
- **Where App Control is on,** Windows restricts what the script may do. It then follows the certificates by name only.
- It looks at policies that arrive as Group Policy does. We haven't tried it on computers that Intune looks after.

### Take signing away again

Do this if you stop using Brigalow, or need to go back. **The order matters.** While Windows and Office run only what's signed, taking the certificate away first stops all of yours, including login scripts, scheduled tasks and macros.

1. **Turn Office's settings back, if you changed them for this** (guide 10). Otherwise signed macros and add-ins stop as well.
2. **Turn off App Control, if you use it.** Stop sending the policy, then remove it from each computer. Removing it from Group Policy or Intune isn't enough by itself, and some versions of Windows need a restart. **If the policy itself is signed, replace it before you remove it, or the computer may not start.** Follow [Microsoft's steps](https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/deployment/disable-appcontrol-policies).
3. **Set Turn on Script Execution back** to what you had before, for Windows PowerShell and for PowerShell 7. If you had nothing, choose **Not Configured**. Windows then uses each computer's own setting, which may not run scripts at all, so try one computer first.
4. **Wait until every computer has all of that.** Run `Get-SigningReadiness.ps1` again. **WindowsPowerShell** and **PowerShell7** should no longer say `AllSigned` anywhere, and **AppControl** shouldn't say `On`, unless you use it for something else. Chase up the ones that say **Unknown**. The script doesn't look at Office, so check its settings on a few computers.
5. **Then take the signing certificate out of Trusted Publishers.** Take out the root and issuing certificates only if nothing else needs them. Your certificate authority's root usually has other uses.
6. Run the script once more. **Certificate** should say `Missing`.

Signed scripts go on working as ordinary scripts after that.

If you're doing this because something bad was signed, use SOP 9. That distrusts the certificate straight away, and stops your scripts on purpose.

## Share signed files

Do these before people open signed files from a file server.

### Tell Windows the server is on your own network

Otherwise, it warns about every program there and doesn't say who signed it. In Group Policy, turn on **Intranet Sites: Include all network paths (UNCs)**. It's under Administrative Templates, Windows Components, Internet Explorer, Internet Control Panel, Security Page. On Windows Server, Enhanced Security mode ignored this setting until we turned that mode off.

![The setting for file servers on your own network](../proof/group-policy/gp-intranet.png){.part width=9.5cm}

### Let only a few people change the shared folder

Without App Control, Windows still runs a signed program after someone has altered it.

### Clear the download mark on each program, installer and Office file

Windows marks anything that's downloaded, and the mark goes with the file to a shared folder. Until it's cleared, Windows 11 can stop the program with **Windows protected your PC**, even though it's signed. Windows Server asks before it runs, and Office opens files in Protected View. Signed scripts run with the mark on.

If you try this yourself, use another computer or a file from a zip. Once you choose **Keep anyway** in Microsoft Edge, Windows lets that copy open without asking.

1. Right-click the signed copy and choose **Properties**.
2. Tick **Unblock** and choose **OK**.

![Clearing the download mark](../proof/windows-lab/clear-download-mark.png){.part width=7cm}

For many files at once, use PowerShell:

```powershell
Get-ChildItem .\Signed -File | Unblock-File
```

### Stop Edge questioning scripts from Brigalow

Microsoft Edge asks people whether to keep every script they download, signed or not. If you'd rather it didn't for Brigalow, turn on **Disable download file type extension-based warnings for specified file types on domains**, under Administrative Templates, Microsoft Edge. List only Brigalow's address:

```text
[{"file_extension":"ps1","domains":["https://brigalow.example.com"]},{"file_extension":"psm1","domains":["https://brigalow.example.com"]},{"file_extension":"psd1","domains":["https://brigalow.example.com"]}]
```

The box in Group Policy takes only one line. If this page has wrapped the text, join it into one line before you paste it.

![Edge's setting in Group Policy](../proof/group-policy/gp-edge.png){.part width=9.5cm}

This worked in our test. It doesn't change the warning for programs and installers, which comes from Microsoft Defender SmartScreen.

### Close an old gap in how Windows checks programs

Windows still says `Valid` when someone adds data inside a program's signature. That can't change the program's own code, but it isn't the file you signed. Microsoft has a [setting that closes the gap](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2014/2915720), called `EnableCertPaddingCheck`. Everything Brigalow signed still passed with it on. It can make other makers' programs look unsigned, so try it on a few computers first. `docs/proof/downloads-and-changes` in the repository has the commands.

### What an administrator sees

When they run a signed installer, Windows names your organisation and the file:

![Windows shows who signed an installer, and its name](../proof/windows-lab/installer-prompt.png)

# Office macros

Brigalow can sign the macros in Word, Excel and PowerPoint files. It's off until you turn it on.

::: warning
**Test it with your own version of Office before you rely on it.** Signed files worked in Excel, Word and PowerPoint 2024 with the macro settings in this guide, and in Excel in Microsoft 365 Apps. We haven't finished testing Word and PowerPoint in Microsoft 365 Apps, or tested older versions. SOP 19 has the test.
:::

## How it differs from scripts

| | PowerShell scripts | Office macros |
|---|---|---|
| **Who decides** | Harmless ones are signed automatically | A person, unless the checks block it |
| **Sandbox** | Runs the script | Scans the file for malware. It can't run macros |
| **What's signed** | The whole script | The macros and forms. Not cells, text or pictures |
| **What makes computers insist on it** | `AllSigned` and App Control | Office's own macro settings |
| **What it needs** | Windows PowerShell or PowerShell 7 | Word, Excel or PowerPoint on Windows, updated since about March 2021 |

Expect more work for reviewers. Choose some who can read VBA, the language macros are written in.

## Turn it on

Your Azure operator adds `--macros` to the deployment command and restarts Brigalow. SOP 19 has the steps, including a test and a way back.

**Keep `--macros` in the command from then on.** A later run without it stops and changes nothing. To turn it off, take it out and add `--turn-off macros` once. That stops new uploads, but people can still download files that are already signed.

## Choose who can upload Office files

![The types of file one person can upload](images/user-types.png)

::: note
**When you turn macros on, anyone who can already upload every type of file can upload Office files too.** People you've limited to certain types can't, until you tick the new box.
:::

1. Open **Users** and choose the person's name.
2. Under **What they can upload**, tick or untick **Office files with macros**.
3. Choose **Save access**. They're signed out, and the change applies when they sign in again.

## Set up Office to insist on signatures

Signing macros doesn't stop unsigned ones. Office does that, once you set these policies. They need the current Office policy templates, and Microsoft says they don't work with Microsoft 365 Apps for business.

| Policy | Set it to | What it does |
|---|---|---|
| **VBA Macro Notification Settings**. In Excel, it's **Macro Notification Settings** | **Disable all except digitally signed macros**, and tick **Require macros to be signed by a trusted publisher** | Runs only macros signed with a certificate you've put on the computer |
| The same policy | Tick **Block certificates from trusted publishers that are only installed in the current user certificate store** | Stops people trusting publishers for themselves |
| **Only trust VBA macros that use V3 signatures** | **Enabled**, once nothing you need has an older signature | Ignores the older, weaker signatures. Brigalow makes only V3 |
| **Block macros from running in Office files from the Internet** | **Enabled** | Stops unsigned macros in downloads and email attachments |
| **Require that application add-ins are signed by Trusted Publisher** | **Enabled**, once you know which add-ins people use | Stops unsigned add-ins that load when a program starts |

They're under **User Configuration, Policies, Administrative Templates**. The V3 policy is in **Microsoft Office 2016, Security Settings, Trust Center**. The others are set for each program, such as **Microsoft Word 2016, Word Options, Security, Trust Center**. The names say 2016 for newer versions too.

![Excel's policies in Group Policy, with three turned on](../proof/group-policy/gp-excel-trust-center.png)

![Macro Notification Settings for Excel](../proof/group-policy/gp-macro-settings.png){.part width=9.5cm}

![The policy for V3 signatures](../proof/group-policy/gp-v3.png){.part width=9.5cm}

::: warning
**Don't leave out the add-in policy.** The macro policies don't cover add-ins that are already installed. In our test on Windows 11, Excel and PowerPoint ran unsigned ones until we turned it on. It covers other makers' add-ins too, so try it with a few people first.
:::

When Office refuses a macro, the file still opens. Excel may show a yellow bar that says macros have been disabled:

![Excel refuses a macro that was swapped after signing](../proof/office-macros/excel-swapped.png){.part}

For people who don't need macros at all, choose **Disable all without notification** instead. In Excel, these choices say *VBA* where the others say *all*.

**The certificate is the same one scripts use.** If you've followed guide 9, it's already in *Trusted Publishers*. If not, do step 1 there first. Trusting it covers everything signed with it: scripts, macros, programs and installers.

::: danger
**Never choose Enable all macros,** not even for testing on a normal computer. Office then stops checking signatures. In our test, Office 2024 ran hidden code that someone could add to a signed file. With signatures checked, it ignored that code and ran only what was signed.
:::

## Things that catch people out

| What happens | Why | What to do |
|---|---|---|
| A signed Excel add-in (`.xlam`) is blocked | Excel blocks add-ins marked as coming from the internet, even signed ones | Give them out from a folder you've made a *Trusted Location* that only administrators can change |
| A signed macro that calls Windows directly doesn't work | Some organisations block that for every macro, and ASD asks for it at Essential Eight levels 2 and 3 | Ask the author to use an ordinary Office command |
| A signed file opens in Protected View, or a form that shows as it opens gives an error | The file still has its download mark | Clear the mark before you share it. See *Share signed files* in guide 9 |
| An add-in stops loading | You turned on the add-in policy, and it isn't signed by a publisher the computer trusts | If your team wrote it, upload it to Brigalow. If not, ask its maker for a signed one, and trust their certificate if you're happy to |
| An old signed macro stops working | You turned on the V3 policy, and it has an older signature | Upload it to Brigalow and use the new copy |
| Someone edits a macro in the signed copy | That removes the signature | They change their own copy and upload it again |

These settings come from Microsoft's guides to [macros from the internet](https://learn.microsoft.com/microsoft-365-apps/security/internet-macros-blocked), [trusted publishers](https://learn.microsoft.com/microsoft-365-apps/security/trusted-publisher) and [V3 signatures](https://support.microsoft.com/topic/2b8b3cae-ad64-4b4b-aa85-c4a98ca6da87). Check them for changes before you roll this out.

# Programs and installers

Brigalow can sign Windows programs (`.exe`), libraries (`.dll` and `.ocx`) and installers (`.msi`). It's off until you turn it on.

::: warning
**Signing programs is only half the job.** Without App Control, unsigned and altered programs still run. Guide 9 covers setting that up.
:::

## How it differs from scripts

| | PowerShell scripts | Programs and installers |
|---|---|---|
| **Who decides** | Harmless ones are signed automatically | A person, unless the checks block it |
| **What a reviewer goes on** | The whole script | Where it came from, what Brigalow can read in it, and trying it out |
| **Sandbox** | Runs the script | Scans the file for malware. It can't run Windows programs |
| **What's signed** | The whole script | The whole file. Signing an installer doesn't sign the files inside it |
| **What makes computers insist on it** | `AllSigned` and App Control | App Control |
| **Largest file** | 20 MB | 50 MB |

Programs are checked one at a time, with nothing else running. A script waits for the one being checked now and at most one more, however many programs are in the queue.

## What changes for reviewers

Nobody can read a finished program the way they can read a script. So whoever uploads one has to fill in **Where did it come from?**, and Brigalow won't take the file without it. The answer is kept with the file and in the audit log.

![What the uploader says about an installer, and what the file says about itself](images/program-about.png)

None of that is proof. A reviewer needs to:

1. **Check where it came from,** by opening the build or asking the maker.
2. **Read what Brigalow found.** For an installer, that's every command and script it runs, and the services, settings and files it installs. For a program, it's the maker, product, version, libraries and warning signs.
3. **Try it out.** They choose **download it to test**. The copy's name ends in `.unsigned`, so it can't start by accident.

![What an installer would do to a computer](images/program-findings.png){.part}

Choose reviewers who can check with the maker, and give them a spare computer that isn't connected to anything important. The steps are in the *User Guide*, guide 10. Once programs are turned on, they're also in Brigalow under **Help**.

## Turn it on

Your Azure operator updates the sandbox image, adds `--programs` to the deployment command and restarts Brigalow. SOP 20 has the steps, including a test and a way back.

**Keep `--programs` in the command from then on.** A later run without it stops and changes nothing. To turn it off, take it out and add `--turn-off programs` once. That stops new uploads, but people can still download files that are already signed.

## Choose who can upload them

::: note
**When you turn programs on, anyone who can already upload every type of file can upload programs too.** People you've limited to certain types can't, until you tick the new box.
:::

1. Open **Users** and choose the person's name.
2. Under **What they can upload**, tick or untick **Programs and installers**.
3. Choose **Save access**. They're signed out, and the change applies when they sign in again.

Keep this list short. Most people who write scripts don't need it.

## What Brigalow won't sign

| File | What to do instead |
|---|---|
| One its maker has already signed | Trust that maker in your App Control policy. Signing it again would hide who made it |
| A Windows driver | Nothing. Drivers need Microsoft's own signature |
| `.zip` or `.cab` | Take the programs and installers out, and upload those |
| `.msix`, `.appx`, `.msp`, and other patches or transforms | They aren't supported yet |
| Anything over 50 MB | A build system can send the file's fingerprint and sign through the PKCS#11 module. **None of Brigalow's checks see the file then.** See `docs/integrations/pkcs11.md` in the repository |

## What it doesn't do

- **It doesn't show that a program is safe.** A signature means a named person accepted this exact file.
- **It doesn't check the files inside an installer.** The malware scan unpacks them, but a reviewer sees only their names and sizes. Get a program signed first, build the installer with the signed copy, then get the installer signed.
- **It doesn't make other organisations' computers trust it.** Windows there will still say the publisher is unknown.

# Build pipelines

A build pipeline can upload files without a person signing in. They go through the same checks. Risky scripts still wait for a reviewer, and so does every Office file, program and installer. A pipeline can never approve anything.

There are two ways for a pipeline to sign in:

| | Short-lived identity | API token |
|---|---|---|
| What it is | Proof from the build system of which pipeline is running | A password for the pipeline |
| Where it's kept | Nowhere. The pipeline asks for a new one each time | In the build system's secret store |
| How long it lasts | Minutes. On GitLab, as long as the job may run | Up to 30 days |
| Tested with | GitHub Actions, GitLab 19.7 and Azure DevOps | Any build system that can use `curl` |

**Use a short-lived identity if you can.** There's nothing to steal, renew or forget about.

**A developer who's also an approver could approve a script they wrote themselves,** if a build sent it. Brigalow knows which build and commit that was, not who wrote what's in it. The page shows the commit and reminds them, but doesn't stop them. So protect the branch first, as below, or name reviewers in the policy who can't change the repository. `docs/guides/pipelines.md` says more, and covers going back to an earlier release.

## Before you trust any pipeline: protect its branch

**Anyone who can change the branch can send files as its pipeline.** A developer who's also an approver could then approve their own script, because Brigalow only knows which build sent it. Brigalow can't see how your branches are set up. GitHub and GitLab tell it whether there's any protection, and not what it is. Azure DevOps tells it nothing. So check this yourself, before the first build is trusted.

| | Where | What to choose |
|---|---|---|
| Azure DevOps | **Repos**, **Branches**, the three dots beside the branch, **Branch policies** | Turn on **Require a minimum number of reviewers**, with at least 1. Leave **Allow requestors to approve their own changes** off, and turn on **Prohibit the most recent pusher from approving their own changes**. Under **When new changes are pushed**, choose **Reset all code reviewer votes**, or somebody could get a harmless change approved and then add to it. Then look at the branch's security: nobody should have **Bypass policies when pushing** or **Bypass policies when completing pull requests** |
| GitHub | The repository's **Settings**, **Rules**, **Rulesets** | A rule for the branch that needs a pull request, at least 1 approval, and **Require approval of the most recent reviewable push**. Turn on **Dismiss stale pull request approvals when new commits are pushed** too. Leave the bypass list empty |
| GitLab | **Settings**, **Repository** for the branch, and **Merge requests** for approvals | Protect the branch, let nobody push to it directly, and need an approval from someone other than the author. Some of GitLab's plans don't have approvals |

**Then try it.** Have a developer change one line on that branch without anyone's approval. It should be refused. Then have them get one approved, and push another line before it's merged. It should need approving again. Keep a picture of the settings with your change record, and look at them again when you review who has access (SOP 5).

## Trust a GitHub pipeline

GitHub signs identities for everyone who uses it, so Brigalow has to know exactly which pipeline is yours.

1. Open a working session (*Azure Deployment Guide*, section 12), signed in as an administrator.
2. Find your repository's permanent number. It stops someone else using the name if the repository is ever deleted:

   ```bash
   gh api repos/example-org/scripts --jq .id
   ```

3. Find the ID of your **automatic** policy. If yours isn't called `scripts-auto`, change the name:

   ```bash
   api "$B/v1/orgs/$ORG/projects/$PROJECT/policies/scripts-auto" | jq -r .id
   ```

4. Save this as `$W/pipelines.json`, with your own values:

   ```json
   [
     {
       "name": "github",
       "issuer": "https://token.actions.githubusercontent.com",
       "jwks_url": "https://token.actions.githubusercontent.com/.well-known/jwks",
       "policy": "<automatic policy ID>",
       "trust": [
         {
           "repository": "example-org/scripts",
           "repository_id": "123456789",
           "ref": "refs/heads/main",
           "workflow_ref": "example-org/scripts/.github/workflows/sign.yml@refs/heads/main",
           "ref_protected": "true"
         }
       ]
     }
   ]
   ```

   All five lines under `trust` are needed, and each has to match exactly. For another pipeline, add another block to `trust`.

   **`ref_protected`** means that GitHub has to say the branch or tag is protected. If somebody takes all its protection away, its builds are refused from then on. Put it on the branch first, as in "Before you trust any pipeline".

5. Add `--pipelines "$W/pipelines.json"` to `$W/app-command`, then run it. Leave it there. A later run without it stops and changes nothing.

The *User Guide* has the pipeline itself. In Brigalow, its files show as uploaded by **example-org/scripts on GitHub**. The audit log also has its full identity, with the branch.

**If you change your signing policies, change `policy` in this file too.** Otherwise, everything the pipeline sends is rejected.

## What GitHub's word for it is worth

GitHub's documentation says that `ref_protected` is true if "branch protections or rulesets are configured for the ref that triggered the workflow run". That's from its [list of variables](https://docs.github.com/en/actions/reference/workflows-and-actions/variables), under `GITHUB_REF_PROTECTED`. The identity has a claim with the same name. GitHub lists it among [the ones it supports](https://token.actions.githubusercontent.com/.well-known/openid-configuration), and doesn't explain it on its [page about identities](https://docs.github.com/en/actions/reference/security/oidc). We looked on 1 January 2027, and haven't tried each kind of protection ourselves.

| | What GitHub says |
|---|---|
| A branch with a protection rule | Protected |
| A branch with a ruleset | Protected on GitHub.com. On your own GitHub Enterprise Server, not known: its documentation leaves rulesets out |
| A tag | The sentence covers tags too, because a ref can be a tag. Nothing says more than that, so try yours |
| A pull request | Not known. It doesn't matter here, because `ref` has to name a branch or a tag |

**It only says that there's some protection.** It doesn't say which rules there are, whether they need a second person, who can get around them or switch them off, or since when. A rule that only stops people from deleting the branch may count. So you still have to look at the settings yourself, as in "Before you trust any pipeline".

Azure DevOps doesn't send anything like it, so there Brigalow can't tell at all.

## If a branch isn't protected, and you've decided that's all right

A small repository with one person in it may have no protection, and some GitHub plans don't offer it for private repositories. If your organisation accepts that, use this line **in place of** `ref_protected`:

```json
"allow_unprotected_branch": "true"
```

It means that anybody who can push to that branch can send files as its build. Write down who decided it, and why. The deployment tool names the branch every time it runs.

## If you trusted a GitHub pipeline before version 1.121

**It goes on working, and nothing changes by itself.** The next time you run `$W/app-command`, the tool lists each rule that doesn't ask for protection. For each of them:

1. Check that the branch is protected.
2. Add `"ref_protected": "true"` to its block in `pipelines.json`.
3. Run `source "$W/app-command"` again, then run the pipeline once.

If it's refused now, the audit log says why, as in "See which pipelines were refused". Protect the branch and run the pipeline again. If its builds can't wait for that, use `allow_unprotected_branch` in place of the line until then. Once a rule has asked for protection, the tool doesn't take it back without one of the two.

A rule you add later has to ask from the start. If you add one in the very first run after the upgrade, the tool can't tell it from your old ones, so look at its list.

If you don't use the Azure tool, add `"ref_protected": "true"` to the rule's `claims` in your identity file. Brigalow doesn't check that for you.

## Trust a GitLab pipeline

Follow the steps for GitHub, with this block in `pipelines.json` instead. If you use both, put both in the list. It works with your own GitLab server or gitlab.com, as long as Brigalow can reach it.

```json
{
  "name": "gitlab",
  "issuer": "https://gitlab.example.gov.au",
  "jwks_url": "https://gitlab.example.gov.au/oauth/discovery/keys",
  "policy": "<automatic policy ID>",
  "trust": [
    {
      "project_path": "platform/scripts",
      "project_id": "42",
      "ref": "main",
      "ref_type": "branch",
      "ref_protected": "true",
      "pipeline_source": "push"
    }
  ]
}
```

All six lines under `trust` are needed, and each has to match exactly. Every one closes a gap:

- **`project_id`** stops someone else using the name if the project is ever deleted. It's on the project's page, under the three dots.
- **`ref_type`** tells a branch from a tag with the same name.
- **`ref_protected`** stops people who can push, but can't change protected branches.
- **`pipeline_source`** keeps out merge requests, which anyone who can open one could use.

We tested this with a real GitLab server:

![A push to the trusted branch was signed. A push to another branch, a merge request and a tag were refused. Those show as Passed because our test expected the refusal](../proof/gitlab/pipelines.png)

## Trust an Azure DevOps pipeline

It's for Azure DevOps Services, not Azure DevOps Server. Follow the steps for GitHub, with this block instead:

```json
{
  "name": "azure-devops",
  "issuer": "https://vstoken.dev.azure.com/<organisation ID>",
  "jwks_url": "https://vstoken.dev.azure.com/.well-known/jwks",
  "policy": "<automatic policy ID>",
  "trust": [
    {
      "org_id": "<organisation ID>",
      "prj_id": "<project ID>",
      "def_id": "12",
      "rpo_id": "<repository ID>",
      "rpo_ref": "refs/heads/main"
    }
  ]
}
```

**You don't have to look these up.** The person setting up the pipeline runs it once before you trust it. It stops, and its log has all five values and the address for `issuer`. None of them are secret. Before you add them, check two things with that person:

- `rpo_ref` is the branch you mean, and you've protected it
- `def_id` is the number after `definitionId=` in the pipeline's address

All five lines under `trust` are needed. Brigalow won't start with fewer.

**Azure DevOps has a weakness the others don't.** It gives every identity the same audience, whoever it's for. So any service or build step that's given this pipeline's identity could use it to send files to Brigalow as this pipeline, until it expires a few minutes later. It could never approve anything. To limit that:

- Never send the pipeline's identity to a service you don't trust.
- Limit who can edit the pipeline and push to its branch. The identity doesn't say which YAML file ran.
- Use each pipeline with one Brigalow organisation only.

## Stop trusting a pipeline

Take its block out of `pipelines.json` and run `source "$W/app-command"`. If it was the only one, put `--turn-off pipelines` in `app-command` in place of `--pipelines` and its file, run it, then take that out again. The pipeline can't sign in once the new version of the site has started, which takes a minute or two. **Users** then no longer lists it under **Builds that need no token**. Files it had already sent stay where they were. If somebody else may have been using it, follow SOP 27.

## See which pipelines were refused

![A refused pipeline in the audit log](images/audit-refused.png)

Open **Audit log** and choose **Sign-ins and access**. Each entry says which pipeline it was, or which API token, and why:

| Reason | What to do |
|---|---|
| Brigalow doesn't trust its repository, branch or workflow file | If it's yours, compare `pipelines.json` with what the entry says. If it isn't, nothing got in |
| The build system says that nothing protects its branch or tag | Protect the branch, then run the pipeline again. If somebody took the protection away, find out who and why |
| Its identity had expired | Ask for a new identity for each request, as the pipeline in the *User Guide* does |
| Its identity was made for something else | Check the organisation ID after `brigalow:` in the pipeline |
| Its API token has expired | Create a new one |
| Its API token has been turned off | Find out who's still using it. **If you turned it off because it was stolen, tell your security team** |
| Whoever made its API token is blocked | Create a new one from your own account |
| Whoever made its API token is no longer an administrator | Create a new one from your own account. If they should still be one, their token works again once they have the role and, for a group, have signed in |

The entry also has the run number, so you can find it in the build system.

**Some refusals aren't recorded.** Nobody can clear the audit log, and anyone on GitHub can get a real identity, so Brigalow limits them. It records the same pipeline and reason once an hour. After 50 in an hour, one entry says there were more. Made-up tokens are refused without an entry, because they could be from anyone.

## Create an API token

A token can upload the same types of file as the person who made it. For a program or installer, the pipeline also has to say where it came from. The *User Guide* shows how.

1. Open a working session, signed in as an administrator.
2. Create the token. This one lasts 30 days, which is the longest allowed. Use the ID of your **automatic** policy. Section 12.1 shows how to find it:

   ```bash
   api "$B/v1/orgs/$ORG/tokens" --data "{\"project\":\"$PROJECT\",\"policy\":\"<policy ID>\",\"expires_at\":$(( $(date +%s) + 2591000 ))}"
   ```

3. Copy `token` from the answer straight into your build system's secret store. Brigalow can't show it again.
4. **Users** now lists the token under **API tokens**, with its ID. You need that to turn it off.
5. **It works only while you're an administrator.** If you change jobs, somebody else has to make a new one first. Every administrator gets an email about a new token.
6. **Note where you put it,** with its ID. Brigalow can show you when it was last used and which files it sent, but not which computer has it.

**Before it runs out,** the **Overview** warns administrators from 5 days before, and they get an email then and again a day before. Make a new token, put it where the old one was, then turn the old one off. The warning goes when you do. Tokens made to last less than a week don't have a warning.

## See which builds are trusted

**Users** lists every build that can send files, in two parts. You need the **Administrator** role.

| Part | What's in it | How to stop one |
|---|---|---|
| **API tokens** | Who made each token, where it sends, when it was last used and when it stops working | Turn the token off, as below |
| **Builds that need no token** | Each build in the server's settings: its build system, what its identity has to say, its branch, and the project and policy it sends to | Whoever runs the server takes it out of the `--pipelines` file and runs the `app` stage again |

![Builds that need no token, on the Users page](images/trusted-builds.png){.part}

**For each build that needs no token, check two things:**

1. **It's still wanted.** Ask whoever looks after that repository. Someone who has left may have added it.
2. **Its branch is protected,** as in "Before you trust any pipeline". If the list has **protected branch or tag** for a build from GitHub or GitLab, it's refused when there's no protection at all. That doesn't say what the protection is, and Azure DevOps doesn't say anything, so look at the settings too. The deployment tool names every branch each time you run it with `--pipelines`, as a reminder.

**Any branch** means the rule doesn't name one, so anyone who can push to that repository can send files as that build. The deployment tool doesn't accept that for GitHub, GitLab or Azure DevOps. If the list says that uploads don't use a build's policy now, nothing it sends gets signed: change `policy` in the file. The list is what the server started with, so a change shows after the next `app` stage.

## Let someone send thousands of files

`Send-ForSigning.ps1` sends a folder of any size from PowerShell, and saves the signed copies. Give the person who runs it:

- the script. **Help** in Brigalow has it, under **Get a script signed from Visual Studio Code**, and so does `scripts/windows` in the source. If their computer only runs signed scripts, get it signed in Brigalow first. A reviewer has to approve it, because it saves files
- three IDs: `$ORG`, `$PROJECT` and `$APP`, which is Brigalow's app in Microsoft Entra

They need the Submitter role and the Azure CLI, and then sign in as themselves. The *User Guide*, guide 12, shows them how. If they can't use the Azure CLI, make them a token that lasts only as long as the work, and turn it off afterwards. Anyone who has it can send files as you until then, but can't approve anything.

To run it every night, use a scheduled task with its own service account and a token. Keep the token in that account's `BRIGALOW_TOKEN` environment variable. `$LASTEXITCODE` says how it went:

| Code | What it means |
|---|---|
| 0 | Everything that can be signed is signed |
| 1 | It had to stop. The message says why, and running it again carries on |
| 2 | Some files are waiting for a reviewer, or for a service that Brigalow can't reach |
| 3 | Some files were blocked or rejected, or couldn't be finished |

## Let developers sign from Visual Studio Code

The same script lets people get one script signed while they're writing it. **Help** in Brigalow has the steps for them, under **Get a script signed from Visual Studio Code**. It shows only if people can sign in with the Azure CLI, which the *Azure Deployment Guide* sets up.

You can save each of them some work:

1. In that guide, choose **download the script**. Upload it to Brigalow, and have a reviewer approve it.
2. Put the signed copy on everyone's computer, as `Brigalow\Send-ForSigning.ps1` in their own user folder.
3. Turn on `AllSigned` with Group Policy, if you haven't. Without it, a program on someone's computer could swap the script for another.

Do this again when a new version of Brigalow comes with a new script.

## Turn a token off

Find its ID on the **Users** page, under **API tokens**. Then, signed in as an administrator:

```bash
api "$B/v1/orgs/$ORG/tokens/<id>" --request DELETE
```

Blocking the person who made a token also turns it off, for good. Taking away their Administrator role stops it for as long as they don't have the role. **Users** still lists it, as not working now, so that you can turn it off for good. If the role came from a group in Entra ID, Brigalow hears that it's gone the next time they sign in. Someone who never signs in again keeps a working token for 30 days at most, so block people who leave.

# Looking after Brigalow

## Which version is this?

Choose **Help**, then **About Brigalow** at the bottom. It shows the version, the commit it was built from and who to ask for help. It also links to a list of the libraries, fonts and styles it's made with, with their licences. Anyone who can sign in can open it. An assessor will ask for this.

![The About page](images/about.png)


## A simple routine

| How often | What to do | Procedure |
|---|---|---|
| Every working day | Check files in progress, approvals that are close to closing, and the SIEM, Threat lists and Email pages | SOP 10 |
| Every working day | Rebuild the sandbox image, so malware signatures are fresh | SOP 12 |
| Monthly | Download the audit log, verify it and store it | SOP 13 |
| Every three months | Review who has each role | SOP 5 |
| Every three months, if owners are asked about their files | Look at what's overdue, and at files that nobody can answer for | SOP 30 |
| When somebody leaves | Hand over the files they look after | SOP 29 |
| Every six months | Practise restoring the database | SOP 15 |
| Every year | Replace the passwords in Key Vault | SOP 18 |
| When there's a release | Upgrade the test site, then production | SOP 14 |
| Two months before it expires | Replace the signing certificate | SOP 8 |
| When your records policy changes | Choose how long to keep files | SOP 21 |

## Take over without a handover

You're the new administrator, and nobody's left to ask. In about an hour, this tells you where things stand. You need the **Administrator** role. Someone with Azure access has to help with the last two rows.

| Find out | Where to look | Write down |
|---|---|---|
| Which version this is | The bottom of **Help** | The version, and whether `docs/changes.md` has a newer one |
| Who may approve, and who else is an administrator | **Users**. Choose **Download for Excel** | Every approver, administrator and custodian. Block anyone who's left (SOP 3) |
| What needs a person, and how many | **Policies**. The ones whose **Limits** column says **In use for uploads that pass every check** or **In use for uploads a person has to approve** (and any that say **In use for scripts a person has to approve**, **In use for programs**, **In use for Office macros**, or **In use for Office macros and programs**) | **Who approves**, and how many approvals |
| Which certificate signs, and when it ends | **Keys**, then the key those policies use | The name it's issued to, the authority that issued it, and the day it ends. Put that day in your calendar, two months early |
| Whether anything's wrong now | **Overview**. Then **SIEM**, **Email** and **Threat lists** | Anything that isn't **Up to date** |
| Which pipelines and tokens use it | **Users**, under **API tokens** and **Builds that need no token**. Then **Folders**, for what's been sent lately | Who made each token, and when it stops. For the other builds, whether each is still wanted and who can change its branch |
| What's backed up | The Azure portal: the database, then **Backup and restore**. It holds everything except the signing key, which stays in Key Vault, and the private folder | How many days are kept, and the last time anyone practised a restore (SOP 15) |
| Where the private folder is | Your Azure team. It has `app-command`, `state.json` and `entra.json`, and you can't upgrade or change settings without it | Where it's kept, and who can open it |

**If you can't find the private folder,** Brigalow goes on working, and nothing needs doing in a hurry. Don't run the deployment tool until you have it, because it's how the tool knows this site.

**Do these first:** make sure there are two administrators, sign one harmless script from start to finish, and read SOP 9 before you need it.

**If signing has stopped,** look in this order. Each step takes a minute:

1. **Scripts.** If it says **Nothing can be signed right now**, it says why: a key that's off, or a certificate that's ended (SOP 8, or SOP 9 if someone turned it off on purpose).
2. **Policies.** If it says **Uploads can't be signed until this is fixed**, it names the policy that's missing. With several projects, it lists them under each project that isn't ready.
3. The page of a file that failed. **Why** says which part didn't answer: the timestamp service, the sandbox or the signing service.
4. `/healthz`. If it says `unavailable`, the database or the vault isn't answering. *When something goes wrong*, in the next guide, has the causes.

## What's kept, and for how long

| Record | Where | How long |
|---|---|---|
| Uploaded files | Database | For good, until you choose a period on the **Retention** page. One person or build can send up to 5 GB in 24 hours unless you change that (see below), so a build that keeps sending the same installer takes about a week to fill 32 GB, not hours. Watch the storage, as below |
| Results, reasons and decisions | Database | Kept, even after the file is deleted |
| Audit log | Database, and your SIEM | Kept in the database. Your SIEM follows its own settings |
| Names and sign-ins | Database | Kept, so old records still make sense |
| Database backups | Azure | 7 days with our template. You can set up to 35 |

## Change how much one person or build can send in a day

It's 5 GB in 24 hours. Whoever runs the server can choose from 1 to 1,000:

| Where Brigalow runs | Setting | Then |
|---|---|---|
| Azure | Add `--gb-a-day 20` to your app command (*Azure Deployment Guide*, section 12), and keep it there. The tool stops if a later run leaves it out | Run the command. Files being checked start again by themselves |
| Your own server | `gb_a_day = 20` under `[intake]` in the settings file | Restart Brigalow |

**Make sure the database has room first.** Our template gives it 32 GB.

Someone who reaches the limit is told so, and that nothing is wrong with the file. In a folder, the rest of the files are listed as **Left out** with that reason, and sending the folder again the next day sends them. A build stops with an error for each one. The limit looks at the last 24 hours, not at the calendar day, and files sent with an API token count towards whoever made it.

## Delete old files

The **Retention** page shows how many files Brigalow is storing. You can choose how many days to keep signed files, and files that weren't signed. SOP 21 has the steps.

![The Retention page](images/retention.png)

- **Days count from when a file was signed, blocked, rejected or closed.** Each time a build collects a signed copy, its days start again, so nothing a build still uses is deleted. Someone downloading a copy from the site doesn't change that. Files on hold, or still being checked or reviewed, are never deleted.
- **A change waits 24 hours,** and every administrator gets an email. If you didn't expect it, empty both boxes and save. That stops it straight away.
- **The file goes, and the record stays:** its name, size and fingerprint, who decided and why, and what the checks found. Copies on computers keep working.
- **Backups still have it** until they expire. That's 7 days with our template.
- **The database doesn't get smaller,** but the space is used again for new files.

Agree on how long to keep uploads with your records team before you start. Uploaded scripts can contain server names and other internal details, and Office files can contain anything that was in the document.

**Watch how full the database gets, especially if you sign programs.** Our template gives it 32 GB, and each program can take up 50 MB. Deleting old files keeps it steady. In the Azure portal, look at the database's **Storage percent**.

## Have owners say whether files are still needed

An approval doesn't end by itself. So a script that somebody needed for a week can stay signed for years. Brigalow can ask each file's owner now and then. **It's off until you turn it on.** You need the **Administrator** role. Auditors can see the setting.

![The setting on the Retention page](images/review-period.png){.part}

1. Open **Retention**. Under **Months until an owner is asked again**, type a whole number from 1 to 36.
2. Choose **Save months**.

| | |
|---|---|
| When a file is due | That many months after it was signed, or after its owner last said **Still needed**. It's always at the end of a day in UTC, which is late morning in eastern Australia |
| Files from before you turned it on | They're spread over the first period, by the day they were signed. With 12 months, a file from 3 March is due on the next 3 March that's at least two weeks away. Nothing is due in the first two weeks, but the first owners hear within a day or two. So tell people first, and hand over the files of anybody who has left. **Files that were signed on the same day are still due together,** such as a big folder you sent when you started |
| Who's asked | The owner, two weeks before and when it's due. Without email, they see it on the **Overview** and in **Signed files** |
| What they can say | **Still needed**, with a reason, or **Stop it**. Each file needs its own answer. There's no button for several at once, because one click for hundreds of files wouldn't be a review. That goes for a folder too |
| If they don't answer | **Nothing is stopped.** A forgotten email mustn't break a department's script. The file shows as **Overdue** to administrators and auditors, on the **Overview**, in **Signed files** and in **Numbers for a period** |
| Which files | Only the newest version with each name that can be used. Not ones that were stopped, are on a threat list, or whose key is off. A file that Brigalow has deleted its copy of is still asked about, because it may still run on computers |
| How soon a change shows | Brigalow makes its list of due files once an hour. Answers, stopped files and turned-off keys count at once |

**Changing it.** A change starts straight away. It doesn't wait 24 hours or need a second person, as deleting files does, because nothing is lost and you can change it back. If you choose a shorter period, no file is due sooner than two weeks from then. Every file that would already be late is due on that day, so there can be many. Empty the box to ask nobody. The answers people gave stay. If you turn it on again, files are spread out again from that day.

**If a lot is overdue,** open **Signed files** and choose **Overdue**. Look for owners who have left, and hand their files over. SOP 30 has the steps for a regular review.

**If nobody is asked when they should be,** check that the file is the newest version, that it has an owner who can open it, and that the **Email** page shows no problem. Brigalow's own log says `couldn't work out which signed files are due` if the hourly job fails. It tries again after five minutes.

## Keep one file for an investigation

A file on hold is never deleted, however old it is. Only administrators and auditors can see the hold. The person who uploaded the file isn't told, because they may be the one you're looking into.

1. Search for the file on **Scripts** and open it.
2. Near the bottom, choose **Put on hold**.
3. Say why. A case number is enough. **You can't take the reason back,** because it goes in the audit log.

   ![A file on hold](images/hold.png)

4. When the investigation is over, open the file again, choose **End the hold** and say why.

Ending a hold takes 24 hours, and every administrator gets an email. If you didn't expect one, open the file, put it back on hold and tell your security team. Someone may be trying to get rid of evidence.

**A hold covers one upload.** Each version of a script is an upload of its own, so search for the script's name or its ticket number, choose **All**, and put every one on hold.

The **Retention** page lists every file on hold. **Do this early.** A hold can't bring back a file that's already been deleted.

## Show people where to get help

Your help desk's name, phone, email and web address can appear on every page. On Azure, add `--support-name` and the others when you deploy.

Your organisation's logo can appear beside its name. It has to be a PNG or SVG file of 256 KB or less. On Azure, add `--logo <file>`. Anywhere else, use the `logo_file` setting.

# When something goes wrong

## A signed script won't run on a computer

For the help desk. You need the computer, or someone at it, and the script's path. You don't need an account in Brigalow for steps 1 to 3.

1. **Get the whole message,** as text or a picture. "It won't run" isn't enough to go on.
2. On that computer, in the same version of PowerShell they used, run these three lines with the script's path:

   ```powershell
   $s = Get-AuthenticodeSignature "C:\Scripts\Restart-Spooler.ps1"
   $s | Format-List Status, StatusMessage; $s.SignerCertificate | Format-List Subject, Issuer, SerialNumber, NotAfter
   Get-ExecutionPolicy -List
   ```

3. Find the cause:

   | Status | What Windows says when it runs | Cause | Who fixes it, and how |
   |---|---|---|---|
   | Valid | "running scripts is disabled on this system" | No script runs on this computer. **`Get-ExecutionPolicy -List` shows `Restricted`,** or `Undefined` on every line | Windows team: set `AllSigned` with Group Policy (guide 9). Downloading the script again won't help |
   | Valid | It asks whether to trust the publisher. In a scheduled task or a remote session nobody can answer, so it stops | The certificate isn't in *Trusted Publishers* on this computer | Windows team: add it with Group Policy (guide 9). Check that the policy reaches this computer: `gpresult /r` |
   | Valid, but **Subject** isn't your organisation's | It asks about a publisher nobody knows | **Somebody else signed it.** Compare **SerialNumber** with the key's page in Brigalow, which puts colons in it | Don't run it. Security team |
   | Valid | "is not digitally signed", but **it names another file** | The script loads a second file, which isn't signed. The path in the message is the one to check | The author: get that file signed too, and keep both together. Then run the three lines on it |
   | UnknownError | "not within its validity period" | The certificate has ended, and the script has no timestamp. It worked until that day | The author: upload the original again. Whoever runs Brigalow: turn timestamps on (*Azure Deployment Guide*), or it happens again with the next certificate |
   | UnknownError | "terminated in a root certificate which is not trusted by the trust provider" | This computer doesn't trust the authority that issued the certificate | Windows team: add the root certificate with Group Policy (guide 9) |
   | HashMismatch | "might have been changed by an unauthorized user or process" | It changed after it was signed. Usually an editor, Git or a chat did it. It could also be tampering | Get a new copy from Brigalow. If nobody can say what changed it, tell the security team |
   | NotSigned | "is not digitally signed" | It's the original, or something took the signature off | Get the signed copy from Brigalow |
   | NotTrusted | "explicitly not trusted on your system" | Your organisation has stopped trusting that certificate, on purpose | Don't run it. Ask the author for a newly signed copy, and tell the security team where this one was |
   | Valid | "Access is denied", or an error from inside the script | The signature isn't the problem | The script's author, or whoever manages the server |

4. **If it came by email or chat,** start again with a copy from Brigalow. Email systems often block `.ps1` files, people rename them to get round that, and a chat can change quotes, dashes and line endings. Renaming a file doesn't break its signature, but pasting its text into a new file does.
5. **To find out whether Brigalow really signed this exact file,** work out its fingerprint with `Get-FileHash`, and have an auditor or administrator search for it in **Signed files**. *Prove who approved one file*, in guide 5, has the steps. **It also shows whether the computer has an old version:** the file's page then says **A newer file with this name has been signed**. Windows can't tell you that, because the old one's signature is still good.

**It works in one PowerShell and not the other?** Windows PowerShell 5.1 and PowerShell 7 each have a setting of their own (guide 9). PowerShell 7.7 also has a fault that says "AuthorizationManager check failed".

::: danger
**Never fix this with `Set-ExecutionPolicy` or `-ExecutionPolicy Bypass`.** That lets every unsigned script run, not just this one. If Group Policy sets it, neither does anything, and you'll have lost time.
:::

## Problems with Brigalow itself

| What you see | Likely cause | What to do |
|---|---|---|
| The page won't load, or says access is denied | The person's network isn't on the allow list | Add the range (SOP 6) |
| Microsoft says the reply address doesn't match | The app registration's address is wrong | Compare it with the *Azure Deployment Guide*, section 6 |
| People see files of another team, or have lost a team's files | Their roles for the whole organisation, and in projects | The table at the end of guide 15 |
| **You don't have access yet** | No role | Give them one, or add them to a group |
| Someone in the right group has no roles | They joined after signing in. Or they're in more than about 200 groups, and Entra ID didn't list them. Their page on **Users** says if that's why | Ask them to sign in again. If that doesn't help, give the role on the **Users** page |
| The members of a policy's directory group can't approve | They haven't signed in since the policy was made, they don't have the Approver role, or Entra ID doesn't send that group | The table under *Use directory groups as approvers* in guide 3 |
| Every build stops, and says it's **set up for a signing policy that uploads don't use now** | The signing key was replaced, and the build still has its old API token, or its old policy in `pipelines.json` | Steps 10 and 11 of SOP 8 |
| Every build from one GitHub or GitLab repository is refused, and the **Audit log** says that **nothing protects its branch or tag** | Somebody took the branch's protection away, or it never had any and the rule asks for it now | Protect it again, and find out who changed it. Guide 12 has what to do if it can't be protected |
| **Overview** says that **messages to your other system haven't arrived** | The system that your webhook tells about requests is off, slow, or has a new certificate. Files are still signed | Tell whoever runs your server. Brigalow tries each message again for a day, and sends what waits once that system answers. After that, search the **Audit log** for `notification.failed` to see what it missed. `docs/guides/webhooks.md` has each reason |
| **Couldn't finish**, once | A sandbox didn't start | Ask them to upload it again |
| **Couldn't finish**, every time | Sandboxes can't start. The registry, network or Azure quota may have changed | Look at the sandbox resource group, whose name ends in `-sandbox`. On Azure, search the workspace's `ContainerAppConsoleLogs` for "checks couldn't finish". Each entry has a short code that says which part failed |
| **What was waiting to be signed no longer matched what was uploaded and approved** | Someone may have changed Brigalow's database. Nothing was signed | SOP 24, straight away |
| **The timestamp service sent an answer that couldn't be trusted**, every time | The service now signs with another certificate, or the one Brigalow was given has expired | Check with the service that the change is real. Then replace `signer.pem`, and `root.pem` if that changed too, and run `app-command` again (*Azure Deployment Guide*, **Add timestamps**). If the change isn't real, take that service out and tell your security team |
| The **Audit log** says that a timestamp service **sent an answer that couldn't be trusted**, but files are still signed | The same. Another service gave the timestamp | Do the same, and soon. You're relying on the other service |
| **The timestamp service isn't available**, or **The signing service didn't respond** | The service is busy, or the site can't reach it. Or someone turned timestamps off with `--turn-off tsa` | If the page says **Waiting to sign**, nothing. Brigalow keeps trying for 24 hours, and signs the file by itself. If this lasts more than an hour, check the service, the network and `app-command`. With more than one service, none of them answers. With only one, name a second (*Azure Deployment Guide*, **Add timestamps**). If the page says **Couldn't finish**, 24 hours have gone. Upload the file again once the service is back, and it needs approving again |
| Everything needs review | That's normal for scripts that change things, and for all Office files, programs and installers | Read guide 3 in the *User Guide* |
| Uploads stay on **Checking** longer than usual | A program or installer is being checked, and each one is checked alone | Wait. The others start when it's finished |
| Every Office file or program **couldn't finish**, but scripts are fine | The sandbox image is too old to know about them | Rebuild it with SOP 12 |
| Brigalow says signing Office macros or programs **isn't turned on**, but it was | Someone turned it off with `--turn-off` | Put `--macros` or `--programs` back in `app-command` and run it (SOP 19 or 20) |
| Office says a signed file's macros are blocked | It's the original and not the signed copy, the certificate isn't in *Trusted Publishers*, or Office is too old | See guide 10, then repeat the test in SOP 19 |
| An unsigned or altered program still runs | App Control isn't enforced on that computer | See guide 9 |
| Unsigned scripts still run in PowerShell 7 | It ignores the Windows PowerShell setting | See *PowerShell 7 needs its own setting* in guide 9 |
| PowerShell 7.7 says "AuthorizationManager check failed" | A fault in that version. It refuses signed scripts too | Use PowerShell 7.6 |
| A signed script is refused, and its status is `NotSigned` or `HashMismatch` | It was saved from an editor or went through Git, which changed its line endings | Download the signed copy again. See *What breaks a signature* in the *User Guide*, guide 6 |
| Windows 11 says **Windows protected your PC** about a signed program | It still has its download mark | Clear it. See *Share signed files* in guide 9 |
| A signed copy can't be downloaded, and its page says it was deleted | It was older than your **Retention** period | Ask for the original and upload it again |
| A program won't run, or an installer fails with error 1625 | App Control doesn't trust it. It may be the original and not the signed copy, or changed since it was signed | Download the signed copy again. If that fails too, check that your policy trusts the certificate |
| Windows asks before running a signed program, or doesn't say who signed it | The file still has its download mark, or Windows doesn't treat the file server as part of your network | See *Share signed files* in guide 9 |
| One signed file can't be downloaded, and it says **Now blocked** | A threat list has named it, a daily check found something harmful, or someone stopped it. Its page says which | SOP 17 |
| No signed files can be downloaded, and their pages say downloads **have stopped** | The key that signed them has been disabled | SOP 9 |
| **Scripts** or **Folders** says **Nothing can be signed right now** (or **Some files can't be signed right now**) | A signing key uploads use has been turned off, or its certificate has expired. The page says which. An active key can't be given a new certificate | Replace the key (SOP 8 from step 3) |
| **Scripts** or **Folders** says that files **can't be signed here yet**, and uploads are refused | The project's key or policies aren't there yet, or a policy has another name than the one in the settings | **Policies** says which project and what's missing. Guide 15 has the steps |
| A key is **Off where it's kept** on **Keys**, and files of one project wait | Somebody turned it off in the vault, or deleted it there | See *A key that's off in the vault* below |
| **Not getting through** on the SIEM page | An expired token, a changed address or an untrusted certificate | SOP 11 |
| **Not getting through** on the Email page, or **Can't update** on Threat lists | A changed permission, password or address | SOP 16 |
| Several warnings in the log within seconds, each with **the database didn't answer** | The database restarted, often because Azure was updating it. People see **Brigalow isn't available just now** meanwhile | Nothing, if it stops within a few minutes. Brigalow carries on by itself. If it doesn't, look at the database in the Azure portal |
| Nothing gets signed, and the log says **the HSM didn't accept the login, so Brigalow has stopped trying** | The PIN was changed, has ended or is locked. Brigalow stopped after one try, so that it doesn't lock the account | Put the right PIN in first, then restart Brigalow. See below |
| Nothing gets signed, and the log says **the HSM didn't accept several logins in a row** | The HSM didn't say why. It may have been away for a long time, or the PIN may be wrong | Stop Brigalow. Check the HSM and the PIN, then start it. See below |
| The whole site is unavailable | Look at `/healthz`. It checks the database and the vault. From version 1.98, the vault alone doesn't close the site unless it also restarts | See below |

## Check the site's health

```bash
curl https://<your Brigalow address>/healthz
```

| Answer | What it means |
|---|---|
| `"status":"ok"` | The database and the signing key both answer |
| `"keys_off": 1` beside that | The site works, and one project's key is off in the vault. The number is how many. It's only there when there are any, so have your monitoring look for it |
| `"status":"unavailable"` | One of them doesn't. If `/livez` still answers, Brigalow itself is running |

Common causes are a stopped database, a key turned off in the vault, or a change to the managed identity's permissions. Another is a database password that was changed in only one place: the log then says **database startup failed** and **it refused**. Run `deploy --stage passwords && source "$W/app-command"`, which sets it in both (SOP 18).

**If the signing key can't be used,** this address says so in under a minute, so have your monitoring watch it. Nothing is signed meanwhile. The site stays open, so people can sign in, upload, read, stop files and turn the key off. **It can't start without the vault, though.** If Azure restarts it in that time, the site is away until the vault answers, and then starts by itself. We've tried this with a stand-in for the vault, not by taking a real one away. A file that's approved in that time says **Waiting to sign**, and Brigalow signs it by itself once the key works again. After 24 hours it says **Couldn't finish**, and then it has to be uploaded and approved again. It's the same if someone turned the key off in the vault: the file is signed if they turn it back on within 24 hours. To stop that, turn the key off in Brigalow too.

### A key that's off in the vault

If several projects have keys and somebody turns one of them off in the vault, or deletes it there, **only that project stops.** The site stays open, and starts again after a restart or an upgrade. Nothing is ever signed with another project's key instead.

| Who | What they see |
|---|---|
| People in that project | **Files have to wait before they're signed**, on **Scripts** and **Folders**. They can still upload, and their files are checked and reviewed as usual |
| Administrators and key custodians | **Off where it's kept** beside the key on **Keys**, a message on **Overview**, **Keys** and **Policies**, and an email if email is set up |
| People in other projects | Nothing. People who only have roles in projects never get the email either |
| Whoever runs the server | `"keys_off"` in the answer from `/healthz`, and **this key is off in the vault** in the log, with the key's name and its project. If the key isn't there at all, the log says that somebody deleted it or that its name in the settings is wrong |

Brigalow notices when it starts, when it next needs the key, or when `/healthz` gets to it. If your monitoring opens that address every minute, it gets to one key each time, so ten keys take about ten minutes. Once it notices, administrators and key custodians get one email naming the key and its project, with no extra setting needed. It doesn't repeat while the key stays off, even after a restart. If the key is turned back on and later off again, they get another email. If it comes back on or is disabled in Brigalow while email is down, the waiting email isn't sent. On an upgrade, any active key already off in the vault triggers the email once email is on.

- **If it was a mistake,** turn it on again in the vault. You don't have to restart anything. Brigalow asks again within a minute, and signs what waits within about ten. Files that have waited for 24 hours say **Couldn't finish**, and have to be sent again.
- **If it was on purpose,** choose **Disable key** in Brigalow too. Then the files that wait are closed, and nobody can download what it signed. Replace it with SOP 8. **If no other project has a key, have it turned on again in the vault first, and leave it on until step 12 of SOP 8 has disconnected it.** Brigalow can't start again while it's off.

**Limits.** Brigalow only emails once it has checked the vault, so keep monitoring `/healthz` (`keys_off`) as well if a team uploads rarely. If email itself isn't working, the **Email** page says why and **Overview**, **Keys** and **Policies** still show the warning.

**Brigalow is as strict as before about everything else.** It doesn't start if only one project has keys and one of them is off, if no other project has a key that signs files, if a key is the wrong kind, if the vault has the key and not the version in the settings, or if the vault doesn't answer. A key for tests doesn't count, on or off. If it couldn't start again, `/healthz` says `unavailable` while it still runs, so you hear before the next restart. We've tried this with a stand-in for the vault, and not in Azure.

**With your own HSM,** Brigalow connects again by itself after the HSM restarts or the network breaks. That can take a few seconds after the HSM is back, and files that wait are signed within ten minutes. Sometimes **a person is needed: if the HSM refuses the PIN, or doesn't say why it didn't accept five logins in a row.** For a refused PIN, Brigalow tries it once and then stops, because more tries could lock the account. The log then says **the HSM didn't accept the login, so Brigalow has stopped trying**. Ask whoever runs the HSM what happened to the PIN, put the right one in the server's settings, and restart Brigalow after that and not before. When nobody knows why the logins failed, check the HSM first and then the PIN. **Stop Brigalow before anybody changes the PIN,** so that it never tries the old one. We've tried this with a software HSM, and not with any maker's.

If someone removed Brigalow's permission to the key, `deploy --stage azure` puts it back (*Azure Deployment Guide*, section 5). If the database has stopped or is damaged, see SOP 15.

# Keep teams apart

Without this, everybody with the Approver, Auditor, Project administrator or Administrator role sees every file that anybody sent. With teams, people only see their own project's files. You don't have to use it, and nothing changes until you give somebody a role in one project.

## What a team is

A team is a **project** with people who only have roles in it. There's nothing else to set up, and no page called "teams".

| Role in one project | What they see | What they can do there |
|---|---|---|
| **Submitter** | Files they sent themselves | Upload files and download the signed copies |
| **Approver** | Every file in the project | Decide about them, never about their own |
| **Auditor** | Every file in the project, its keys and policies, who downloaded what, the numbers, and who approves whom | Change nothing |
| **Project administrator** | Every file in the project, its keys and policies | Make policies for the project. Not projects |

**Administrator** and **Key custodian** are always for the whole organisation. An administrator gives out the roles, and a custodian has to know everything that a key signed.

One person can have different roles in different projects, such as Approver in Payroll and Submitter in Finance. At the top of each page, people read which roles they have and where.

::: warning
**A role for the whole organisation always wins.** Somebody who is an Approver for the whole organisation and an Auditor in Payroll sees every project's files and can approve in all of them. Giving somebody a role in one project never takes anything away, so you have to take the wider role away yourself.

**Key custodian is the one exception,** as it always was: a custodian never uploads or approves, whatever other roles they have.
:::

## Set up a team

Do these in order. Whoever already works in Brigalow keeps their access until the last step.

1. On **Overview**, choose **Create a project** and give it the team's name. Its page shows the project's ID.
2. Choose names for its two policies, such as `payroll-auto` and `payroll-review`. Put the team's name in them, so that nobody mixes them up. The first is for files that are signed by themselves, and the second for files that need a person. Nobody makes them yet.
3. Give the project's ID and those names to whoever runs the server. They let people upload to the project, as in the table below, and Brigalow starts again.
4. Have a key custodian add the project's key on **Keys** and give it a certificate (guide 4). Each team needs a key of its own, because a key belongs to one project. Then make the two policies on **Policies** with that key, and exactly the names from step 2 (guide 3). For the one that needs a person, **Anyone with the Approver role** is usually right. It means approvers in this project, and any for the whole organisation. If you name people instead, only approvers in this project can be chosen, so give them that role first (step 5).
5. Give people their roles. Open **Users**, choose a name, and open **Roles in one project**. Tick what they need beside the project, and choose **Save access**. They're signed out, and it counts from their next sign-in. Give each team at least two approvers, because nobody can approve their own files, and somebody who can upload.
6. **Take away their roles for the whole organisation.** Untick them on the same page. You can do steps 5 and 6 in one save. If a group gives the role, take the person out of that group, then choose **Only sign them out**.

![One person's roles, in projects and for the whole organisation](images/user-in-teams.png)

::: warning
**Step 6 is the one that keeps teams apart.** Until it's done, those people see every project's files, whatever you ticked in step 5.
:::

**Step 3 is the same change on each kind of installation:**

| | What to change | What starts it |
|---|---|---|
| **Azure** | An entry in `projects.json`, and `--projects` in `app-command`. The tool also makes the key in the vault, and prints the ID that the key custodian needs in step 4. The *Azure Deployment Guide*, section 12, has the steps | `source "$W/app-command"` |
| **Docker** | Another `[[intake.bindings]]` block in `config.toml` | Restart Brigalow |
| **Kubernetes** | The same block, in `config.toml` in the Secret that `existingSecret` names | Restart the pod |

The block for Docker and Kubernetes. The entry on Azure has the same names in it:

```toml
[[intake.bindings]]
org = "11111111-1111-4111-8111-111111111111"
project = "22222222-2222-4222-8222-222222222222"
auto_policy = "payroll-auto"
review_policy = "payroll-review"
macros = false
programs = false
without_review = "plain"
```

**Between steps 3 and 4, Brigalow doesn't take files for the new project.** They couldn't be signed, so it refuses them at once and keeps nothing. People there read **Files can't be signed here yet** on **Scripts** and **Folders**, and whether a key custodian or an administrator has to do something first. A build gets the same answer, and sends its files again the next time it runs. In a folder, they're listed as left out. People in other projects hear nothing, and their files are signed as usual.

![What people there read until the key and the policies are ready](images/scripts-not-yet.png){.part}

**Overview**, **Keys** and **Policies** tell you which projects aren't ready. **Policies** has the names of the policies that are missing, for each project. If only some are there, Brigalow takes files again: those that need the missing one end as **Couldn't finish**, and **Scripts** says that **some files can't be signed yet**.

![What's missing, for each project](images/policies-projects.png){.part}

**If you use groups,** have them added in step 3 too, so that Brigalow starts again only once.

## Give roles with groups

A group in your sign-in service can give a role in one project. Whoever runs the server adds it to the settings. **It has a list of its own, `group_projects`,** beside `group_roles` in the identity file, under `human`:

```json
"group_roles": {
  "signing-admins": "org_admin",
  "signing-custodians": "key_custodian"
},
"group_projects": [
  { "group": "payroll-approvers", "role": "approver", "project": "22222222-2222-4222-8222-222222222222" },
  { "group": "payroll-staff", "role": "submitter", "project": "22222222-2222-4222-8222-222222222222" }
]
```

| | |
|---|---|
| `group` | The group exactly as your sign-in service names it. Entra ID sends the group's ID |
| `role` | `submitter`, `approver`, `auditor` or `project_admin` |
| `project` | The project's ID, from its page |
| Without the setting | Empty. Groups then only give roles for the whole organisation, as before |
| The most | 2,000 entries. One group can be there more than once, for other roles or projects |

- **Docker:** `identity.json` in the folder with the configuration. Restart Brigalow after you change it.
- **Kubernetes:** the same file, in the Secret that `existingSecret` names. Restart the pod, because it reads the file when it starts.
- **Azure:** put only the list in a file, such as `teams.json` in your private folder, and add `--teams "$W/teams.json"` to `app-command`. Keep it there: a later run without it stops and changes nothing. We haven't tried this in Azure yet. If Entra ID sends only the groups that are assigned to the app (*Azure Deployment Guide*, section 6), assign these too.

**What's in the list shows on Users,** near the bottom, under **Groups that give a role in one project**.

| What happens | What Brigalow does |
|---|---|
| Somebody joins or leaves a group | It hears at their next sign-in, which is within an hour. Each sign-in replaces what the groups gave before. Roles that an administrator gave stay |
| An entry has a project that isn't there | Nobody gets that role. **Users** and the server's log say which ID it is |
| The project's ID is right, but it's another team's | That's the one they get. Check the list on **Users** |
| A group is in `group_roles` and `group_projects` | **Brigalow doesn't start,** and says which entry. Everybody in the group would have had the role for the whole organisation. Keep it in one of the two |
| An entry has another mistake, such as `org_admin` as its role | Brigalow doesn't start, and says which entry |
| Somebody is in more than about 200 groups | The sign-in service leaves their groups out, so none gives them a role, here either. **Users** says so beside their name. Give them their roles there, or have the service send only Brigalow's groups (*Azure Deployment Guide*, section 6) |

## Move from today's roles to teams

You don't have to do it in one day. People who still have a role for the whole organisation work as before.

1. Open **Users** and choose **Download for Excel**. Keep it as your record of how things were.
2. Decide who belongs to which team. Keep two administrators, and at least one auditor for the whole organisation, because only they can read the audit log.
3. Do one team first: the steps under *Set up a team*. Then check it, as below.
4. Do the next one. With groups, make new ones for each team. Don't reuse one that's in `group_roles`.

**Files from before stay where they are.** Each belongs to the project it was sent to, and that can't be changed. If everybody used one project until now, everybody who gets a role in it sees all of those files. To have a fresh start, make a new project for each team, and give only a few people a role in the old one.

**Files that wait for approval** go on waiting. Approvers in the file's project can decide. If somebody had approved one that needs two, and isn't an approver there any more, that approval stops counting and others are asked.

**Look at who looks after signed files.** Somebody who loses access to a project can't answer for its files any more, except ones they sent. Their page on **Users** says how many they look after. Hand those over (guide 2).

## Check that it works

![Users, once there are teams](images/users-teams.png)

1. Open **Users**. Once there are teams, a line above the people says how many see every project's files. Open it. It has everybody with a role for the whole organisation who has signed in, with what they see. **Whoever has "Every file, in every project" beside their name isn't kept apart from any team,** so check that each one should be there.
   **Under it are the groups that give such a role. Look at who's in each one, in your sign-in service.** Brigalow only knows people once they've signed in. If 40 people are in the approvers' group and 12 have used Brigalow, it shows 12, and the other 28 see every team's files the day they first sign in.
   If you take somebody out of a group while they're signed in, they keep what it gave them until their session ends, within an hour. To end it now, open their name and choose **Only sign them out**.
2. Look at **Check who has these roles**. It says which projects have nobody who can approve, only one, or nobody who can upload.
3. Choose **Filter**, pick a project and choose **Show**. That's everybody with a role in it, and where each role comes from.
4. Open one person's page. **What their roles come to** says in words which files they see.
5. **Sign in as somebody in the team,** or sit beside them:
   - **Scripts** and **Signed files** have their project's files and no others. Searching for the name of another team's file finds nothing.
   - The address of another team's file says **Page not found**, the same as an address that never existed.
   - The menu has no **Audit log**, **Users**, **Threat lists**, **Email** or **Retention**.

**Download for Excel** on **Users** gets three more columns once there are teams: roles in one project from groups, the ones given in Brigalow, and **Whose files they can see**. Use that for your access review, together with the members of those groups. The spreadsheet has nobody who hasn't signed in.

## What stays visible to other teams

Files, file names, people's names beside them, tickets and reasons stay with their team. A few things don't, and you should know them before you rely on this:

- **That a file was stopped.** Stopping covers every copy of a file, whichever team has it, because a harmful file is harmful everywhere. The other team sees that theirs was stopped, and not by whom, why, or where the other copy is.
- **That another copy exists.** Somebody who tries to stop their own file, while another team has exactly the same one, hears that they can't and has to ask an administrator. Nobody can hide that without leaving the other copy in use. They don't hear whose it is, where it is or what it's called.
- **A file that has the code of a stopped one.** A reviewer hears that there is one, and not which.
- **Everybody with a role for the whole organisation** sees the names of all projects. That includes somebody with only Submitter for the whole organisation. They see only their own files, can send to every project, and see requests that were sent from a command line with only a fingerprint, for every project.
- **Your SIEM** gets every audit entry, and **webhooks** tell your other system about every project. So whoever reads those sees all teams. So does whoever runs the server or the database.
- **That Brigalow is busy.** Files from all teams wait in one queue, and only one search for code runs at a time.
- **Somebody who changes teams still sees files they sent themselves,** also for their old team. Copies that people downloaded are theirs to keep.

## What's closed to people in teams

These are about the whole organisation, so they need a role for all of it. People in teams don't see them in the menu:

| Closed | Why |
|---|---|
| The audit log and its downloads | An entry doesn't say which project it's about. An auditor in a team can't read it in this version |
| The list of blocked files for App Control | With some files missing it would look complete, and computers would run the rest |
| **Threat lists**, **Email**, **Retention** and the SIEM page | They count or name things from every project. A file's own page still says if it's on a threat list |
| **Users**, making projects, and handing files over | Only administrators |
| Keys: making, activating and turning them off | Only key custodians |

## Go back

**To stop uploads to one project,** let the files that wait there be decided first. Then have whoever runs the server take its entry out. On Azure, that needs `--project-gone` with its name (*Azure Deployment Guide*, section 12). People still see what was sent, and can download it while the key is active on **Keys**.

**To stop using teams,** give people back their roles for the whole organisation, then untick the ones in projects. Take `group_projects` out of the settings and restart. Files stay where they are. Each person sees everything again from their next sign-in.

**To go back to a version before 1.122,** follow SOP 34. Two things are different from other versions:

- **The list of groups has to come out of the settings first.** An older version doesn't know `group_projects`, and won't start with it.
- **People who only have roles in projects can't get in there.** An older version doesn't know those roles. It says that they have no access yet, and lists them as waiting for it. That's the safe side: it never shows them more.

## When you upgrade

Nothing changes for anybody until you give out the first role in a project. The person's page in **Users** has one new closed section, **Roles in one project**.

::: warning
**Don't give out roles in projects while an old server is still running,** such as during an upgrade with two copies, or before the last one has stopped. An old server fails a file that a team's approver has approved. It turns people in teams away at sign-in, and tells administrators by email that they're waiting for access. Its emails about a stopped file also give the reason to people who have the same file in another project.
:::

## If something isn't right

| What you see | Likely cause | What to do |
|---|---|---|
| Somebody in a team still sees other teams' files | They have a role for the whole organisation too | Open their page. **What their roles come to** says which one. Take it away, in the group if that's where it comes from |
| **You don't have access yet**, and they were in a team yesterday | They left the group, or are in too many | Look at their page on **Users**. It says if their groups were left out |
| **Nobody can upload to** a project **yet** | The server's settings don't name the project | Step 3 under *Set up a team* |
| **Files can't be signed here yet** or **Some files can't be signed yet**, and **Policies** names a policy that's missing | Nobody has made it yet, or its name isn't exactly the one in the settings | Make it with that name, or have the name in the settings corrected |
| **Policies** says that **no project has the ID** in the settings, or **Check who has these roles** shows an ID in place of a project's name | The settings have an ID that no project has | Compare it with the one on the project's page, and have whoever runs the server correct it |
| Nobody can approve a file | The project has no approver besides whoever sent it, or the policy names people who've left | Give somebody the role there. If the policy names people, make a new one (SOP 7) |
| The server doesn't start, and the log names **human.group_projects** | A mistake in that entry. The message says what | Correct it. On Azure, the old copy keeps running until then. With Docker or Kubernetes, the site is away |
| **Somebody else has changed their access**, when you save a person's page | Another administrator changed it after you opened the page. Nothing was saved, because that could have given a role back | Open the page again, look at what they have now, and make your change |
| A key custodian was given **Approver** in a project, and can't approve | A custodian never uploads or approves, whatever other roles they have. It does show them that project's files | Give the role to somebody else |

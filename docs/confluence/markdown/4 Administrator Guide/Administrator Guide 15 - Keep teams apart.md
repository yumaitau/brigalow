# Administrator Guide 15 - Keep teams apart

Without this, everybody with the Approver, Auditor, Project administrator or Administrator role sees every file that anybody sent. With teams, people only see their own project’s files. You don’t have to use it, and nothing changes until you give somebody a role in one project.

## 15.1 What a team is

A team is a **project** with people who only have roles in it. There’s nothing else to set up, and no page called “teams”.

| Role in one project | What they see | What they can do there |
|----|----|----|
| **Submitter** | Files they sent themselves | Upload files and download the signed copies |
| **Approver** | Every file in the project | Decide about them, never about their own |
| **Auditor** | Every file in the project, its keys and policies, who downloaded what, the numbers, and who approves whom | Change nothing |
| **Project administrator** | Every file in the project, its keys and policies | Make policies for the project. Not projects |

**Administrator** and **Key custodian** are always for the whole organisation. An administrator gives out the roles, and a custodian has to know everything that a key signed.

One person can have different roles in different projects, such as Approver in Payroll and Submitter in Finance. At the top of each page, people read which roles they have and where.

> **Warning:** **A role for the whole organisation always wins.** Somebody who is an Approver for the whole organisation and an Auditor in Payroll sees every project’s files and can approve in all of them. Giving somebody a role in one project never takes anything away, so you have to take the wider role away yourself.
>
> **Key custodian is the one exception,** as it always was: a custodian never uploads or approves, whatever other roles they have.

## 15.2 Set up a team

Do these in order. Whoever already works in Brigalow keeps their access until the last step.

1.  On **Overview**, choose **Create a project** and give it the team’s name. Its page shows the project’s ID.
2.  Choose names for its two policies, such as `payroll-auto` and `payroll-review`. Put the team’s name in them, so that nobody mixes them up. The first is for files that are signed by themselves, and the second for files that need a person. Nobody makes them yet.
3.  Give the project’s ID and those names to whoever runs the server. They let people upload to the project, as in the table below, and Brigalow starts again.
4.  Have a key custodian add the project’s key on **Keys** and give it a certificate (guide 4). Each team needs a key of its own, because a key belongs to one project. Then make the two policies on **Policies** with that key, and exactly the names from step 2 (guide 3). For the one that needs a person, **Anyone with the Approver role** is usually right. It means approvers in this project, and any for the whole organisation. If you name people instead, only approvers in this project can be chosen, so give them that role first (step 5).
5.  Give people their roles. Open **Users**, choose a name, and open **Roles in one project**. Tick what they need beside the project, and choose **Save access**. They’re signed out, and it counts from their next sign-in. Give each team at least two approvers, because nobody can approve their own files, and somebody who can upload.
6.  **Take away their roles for the whole organisation.** Untick them on the same page. You can do steps 5 and 6 in one save. If a group gives the role, take the person out of that group, then choose **Only sign them out**.

![One person’s roles, in projects and for the whole organisation](images/user-in-teams.png)

*Figure 1. One person’s roles, in projects and for the whole organisation*

> **Warning:** **Step 6 is the one that keeps teams apart.** Until it’s done, those people see every project’s files, whatever you ticked in step 5.

**Step 3 is the same change on each kind of installation:**

|  | What to change | What starts it |
|----|----|----|
| **Azure** | An entry in `projects.json`, and `--projects` in `app-command`. The tool also makes the key in the vault, and prints the ID that the key custodian needs in step 4. The *Azure Deployment Guide*, section 12, has the steps | `source "$W/app-command"` |
| **Docker** | Another `[[intake.bindings]]` block in `config.toml` | Restart Brigalow |
| **Kubernetes** | The same block, in `config.toml` in the Secret that `existingSecret` names | Restart the pod |

The block for Docker and Kubernetes. The entry on Azure has the same names in it:

``` toml
[[intake.bindings]]
org = "11111111-1111-4111-8111-111111111111"
project = "22222222-2222-4222-8222-222222222222"
auto_policy = "payroll-auto"
review_policy = "payroll-review"
macros = false
programs = false
without_review = "plain"
```

**Between steps 3 and 4, Brigalow doesn’t take files for the new project.** They couldn’t be signed, so it refuses them at once and keeps nothing. People there read **Files can’t be signed here yet** on **Scripts** and **Folders**, and whether a key custodian or an administrator has to do something first. A build gets the same answer, and sends its files again the next time it runs. In a folder, they’re listed as left out. People in other projects hear nothing, and their files are signed as usual.

![What people there read until the key and the policies are ready](images/scripts-not-yet.png)

*Figure 2. What people there read until the key and the policies are ready*

**Overview**, **Keys** and **Policies** tell you which projects aren’t ready. **Policies** has the names of the policies that are missing, for each project. If only some are there, Brigalow takes files again: those that need the missing one end as **Couldn’t finish**, and **Scripts** says that **some files can’t be signed yet**.

![What’s missing, for each project](images/policies-projects.png)

*Figure 3. What’s missing, for each project*

**If you use groups,** have them added in step 3 too, so that Brigalow starts again only once.

## 15.3 Give roles with groups

A group in your sign-in service can give a role in one project. Whoever runs the server adds it to the settings. **It has a list of its own, `group_projects`,** beside `group_roles` in the identity file, under `human`:

``` json
"group_roles": {
  "signing-admins": "org_admin",
  "signing-custodians": "key_custodian"
},
"group_projects": [
  { "group": "payroll-approvers", "role": "approver", "project": "22222222-2222-4222-8222-222222222222" },
  { "group": "payroll-staff", "role": "submitter", "project": "22222222-2222-4222-8222-222222222222" }
]
```

|  |  |
|----|----|
| `group` | The group exactly as your sign-in service names it. Entra ID sends the group’s ID |
| `role` | `submitter`, `approver`, `auditor` or `project_admin` |
| `project` | The project’s ID, from its page |
| Without the setting | Empty. Groups then only give roles for the whole organisation, as before |
| The most | 2,000 entries. One group can be there more than once, for other roles or projects |

- **Docker:** `identity.json` in the folder with the configuration. Restart Brigalow after you change it.
- **Kubernetes:** the same file, in the Secret that `existingSecret` names. Restart the pod, because it reads the file when it starts.
- **Azure:** put only the list in a file, such as `teams.json` in your private folder, and add `--teams "$W/teams.json"` to `app-command`. Keep it there: a later run without it stops and changes nothing. We haven’t tried this in Azure yet. If Entra ID sends only the groups that are assigned to the app (*Azure Deployment Guide*, section 6), assign these too.

**What’s in the list shows on Users,** near the bottom, under **Groups that give a role in one project**.

| What happens | What Brigalow does |
|----|----|
| Somebody joins or leaves a group | It hears at their next sign-in, which is within an hour. Each sign-in replaces what the groups gave before. Roles that an administrator gave stay |
| An entry has a project that isn’t there | Nobody gets that role. **Users** and the server’s log say which ID it is |
| The project’s ID is right, but it’s another team’s | That’s the one they get. Check the list on **Users** |
| A group is in `group_roles` and `group_projects` | **Brigalow doesn’t start,** and says which entry. Everybody in the group would have had the role for the whole organisation. Keep it in one of the two |
| An entry has another mistake, such as `org_admin` as its role | Brigalow doesn’t start, and says which entry |
| Somebody is in more than about 200 groups | The sign-in service leaves their groups out, so none gives them a role, here either. **Users** says so beside their name. Give them their roles there, or have the service send only Brigalow’s groups (*Azure Deployment Guide*, section 6) |

## 15.4 Move from today’s roles to teams

You don’t have to do it in one day. People who still have a role for the whole organisation work as before.

1.  Open **Users** and choose **Download for Excel**. Keep it as your record of how things were.
2.  Decide who belongs to which team. Keep two administrators, and at least one auditor for the whole organisation, because only they can read the audit log.
3.  Do one team first: the steps under *Set up a team*. Then check it, as below.
4.  Do the next one. With groups, make new ones for each team. Don’t reuse one that’s in `group_roles`.

**Files from before stay where they are.** Each belongs to the project it was sent to, and that can’t be changed. If everybody used one project until now, everybody who gets a role in it sees all of those files. To have a fresh start, make a new project for each team, and give only a few people a role in the old one.

**Files that wait for approval** go on waiting. Approvers in the file’s project can decide. If somebody had approved one that needs two, and isn’t an approver there any more, that approval stops counting and others are asked.

**Look at who looks after signed files.** Somebody who loses access to a project can’t answer for its files any more, except ones they sent. Their page on **Users** says how many they look after. Hand those over (guide 2).

## 15.5 Check that it works

![Users, once there are teams](images/users-teams.png)

*Figure 4. Users, once there are teams*

1.  Open **Users**. Once there are teams, a line above the people says how many see every project’s files. Open it. It has everybody with a role for the whole organisation who has signed in, with what they see. **Whoever has “Every file, in every project” beside their name isn’t kept apart from any team,** so check that each one should be there. **Under it are the groups that give such a role. Look at who’s in each one, in your sign-in service.** Brigalow only knows people once they’ve signed in. If 40 people are in the approvers’ group and 12 have used Brigalow, it shows 12, and the other 28 see every team’s files the day they first sign in. If you take somebody out of a group while they’re signed in, they keep what it gave them until their session ends, within an hour. To end it now, open their name and choose **Only sign them out**.
2.  Look at **Check who has these roles**. It says which projects have nobody who can approve, only one, or nobody who can upload.
3.  Choose **Filter**, pick a project and choose **Show**. That’s everybody with a role in it, and where each role comes from.
4.  Open one person’s page. **What their roles come to** says in words which files they see.
5.  **Sign in as somebody in the team,** or sit beside them:
    - **Scripts** and **Signed files** have their project’s files and no others. Searching for the name of another team’s file finds nothing.
    - The address of another team’s file says **Page not found**, the same as an address that never existed.
    - The menu has no **Audit log**, **Users**, **Threat lists**, **Email** or **Retention**.

**Download for Excel** on **Users** gets three more columns once there are teams: roles in one project from groups, the ones given in Brigalow, and **Whose files they can see**. Use that for your access review, together with the members of those groups. The spreadsheet has nobody who hasn’t signed in.

## 15.6 What stays visible to other teams

Files, file names, people’s names beside them, tickets and reasons stay with their team. A few things don’t, and you should know them before you rely on this:

- **That a file was stopped.** Stopping covers every copy of a file, whichever team has it, because a harmful file is harmful everywhere. The other team sees that theirs was stopped, and not by whom, why, or where the other copy is.
- **That another copy exists.** Somebody who tries to stop their own file, while another team has exactly the same one, hears that they can’t and has to ask an administrator. Nobody can hide that without leaving the other copy in use. They don’t hear whose it is, where it is or what it’s called.
- **A file that has the code of a stopped one.** A reviewer hears that there is one, and not which.
- **Everybody with a role for the whole organisation** sees the names of all projects. That includes somebody with only Submitter for the whole organisation. They see only their own files, can send to every project, and see requests that were sent from a command line with only a fingerprint, for every project.
- **Your SIEM** gets every audit entry, and **webhooks** tell your other system about every project. So whoever reads those sees all teams. So does whoever runs the server or the database.
- **That Brigalow is busy.** Files from all teams wait in one queue, and only one search for code runs at a time.
- **Somebody who changes teams still sees files they sent themselves,** also for their old team. Copies that people downloaded are theirs to keep.

## 15.7 What’s closed to people in teams

These are about the whole organisation, so they need a role for all of it. People in teams don’t see them in the menu:

| Closed | Why |
|----|----|
| The audit log and its downloads | An entry doesn’t say which project it’s about. An auditor in a team can’t read it in this version |
| The list of blocked files for App Control | With some files missing it would look complete, and computers would run the rest |
| **Threat lists**, **Email**, **Retention** and the SIEM page | They count or name things from every project. A file’s own page still says if it’s on a threat list |
| **Users**, making projects, and handing files over | Only administrators |
| Keys: making, activating and turning them off | Only key custodians |

## 15.8 Go back

**To stop uploads to one project,** let the files that wait there be decided first. Then have whoever runs the server take its entry out. On Azure, that needs `--project-gone` with its name (*Azure Deployment Guide*, section 12). People still see what was sent, and can download it while the key is active on **Keys**.

**To stop using teams,** give people back their roles for the whole organisation, then untick the ones in projects. Take `group_projects` out of the settings and restart. Files stay where they are. Each person sees everything again from their next sign-in.

**To go back to a version before 1.122,** follow SOP 34. Two things are different from other versions:

- **The list of groups has to come out of the settings first.** An older version doesn’t know `group_projects`, and won’t start with it.
- **People who only have roles in projects can’t get in there.** An older version doesn’t know those roles. It says that they have no access yet, and lists them as waiting for it. That’s the safe side: it never shows them more.

## 15.9 When you upgrade

Nothing changes for anybody until you give out the first role in a project. The person’s page in **Users** has one new closed section, **Roles in one project**.

> **Warning:** **Don’t give out roles in projects while an old server is still running,** such as during an upgrade with two copies, or before the last one has stopped. An old server fails a file that a team’s approver has approved. It turns people in teams away at sign-in, and tells administrators by email that they’re waiting for access. Its emails about a stopped file also give the reason to people who have the same file in another project.

## 15.10 If something isn’t right

| What you see | Likely cause | What to do |
|----|----|----|
| Somebody in a team still sees other teams’ files | They have a role for the whole organisation too | Open their page. **What their roles come to** says which one. Take it away, in the group if that’s where it comes from |
| **You don’t have access yet**, and they were in a team yesterday | They left the group, or are in too many | Look at their page on **Users**. It says if their groups were left out |
| **Nobody can upload to** a project **yet** | The server’s settings don’t name the project | Step 3 under *Set up a team* |
| **Files can’t be signed here yet** or **Some files can’t be signed yet**, and **Policies** names a policy that’s missing | Nobody has made it yet, or its name isn’t exactly the one in the settings | Make it with that name, or have the name in the settings corrected |
| **Policies** says that **no project has the ID** in the settings, or **Check who has these roles** shows an ID in place of a project’s name | The settings have an ID that no project has | Compare it with the one on the project’s page, and have whoever runs the server correct it |
| Nobody can approve a file | The project has no approver besides whoever sent it, or the policy names people who’ve left | Give somebody the role there. If the policy names people, make a new one (SOP 7) |
| The server doesn’t start, and the log names **human.group_projects** | A mistake in that entry. The message says what | Correct it. On Azure, the old copy keeps running until then. With Docker or Kubernetes, the site is away |
| **Somebody else has changed their access**, when you save a person’s page | Another administrator changed it after you opened the page. Nothing was saved, because that could have given a role back | Open the page again, look at what they have now, and make your change |
| A key custodian was given **Approver** in a project, and can’t approve | A custodian never uploads or approves, whatever other roles they have. It does show them that project’s files | Give the role to somebody else |

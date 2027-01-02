# SOP 14 - Upgrade Brigalow

| Procedure |                                                              |
|-----------|--------------------------------------------------------------|
| Purpose   | Move to a newer version safely                               |
| Who       | Azure operator                                               |
| When      | A new version is available. Test site first, then production |
| Time      | 45 minutes, with a few minutes’ interruption                 |

**Before you start**

- Read `docs/changes.md` in the new version. For each version, it says what’s new, whether it changes the database, and what you have to do.
- Check that the test site has run the new version for at least a few days.
- Tell people when it will happen. Anyone partway through signing in will have to start again.

**Steps**

1.  Note the time, and the version you have now. It’s at the bottom of Brigalow’s **Help** page, from version 1.83 on. In the folder you installed from, `git describe --tags --always` shows it too. Versions before 1.81 have no tag, so it shows a short code instead. Use that wherever these steps say `v1.82`. If you had to go back, you’d build that version, and restore the database to this moment if the upgrade had changed it.

2.  Download the audit log as evidence (SOP 13). Then open **Scripts**, choose **Signed files**, clear the search and choose **Download for Excel**. Keep it as `before.csv`. Once in a while, a version changes which file counts as the newest, or is marked for a reviewer. When you’ve finished, download the list again as `after.csv`, and see which ones changed in PowerShell:

    ``` powershell
    $newer = 'A newer file with this name was signed (UTC)'
    $was = @{}
    Import-Csv .\before.csv | ForEach-Object { $was[$_.Link] = "$([bool] $_.$newer) $($_.Now)" }
    Import-Csv .\after.csv |
      Where-Object { $was.ContainsKey($_.Link) -and $was[$_.Link] -ne "$([bool] $_.$newer) $($_.Now)" } |
      Select-Object File, Now, @{ n = 'Newest'; e = { -not $_.$newer } }, Link | Format-List
    ```

    No answer means that nothing changed. **For each file it lists, look at where it’s used.** If it isn’t the newest any more, put the newest one there.

3.  Get the version you tested. **Clone the repository again, into a new folder,** so that nothing from before is in it. Your private folder stays where it is. In the new folder, this lists the versions, then moves to one:

    ``` bash
    git fetch --tags
    git tag --sort=version:refname
    git checkout v1.123
    git rev-parse HEAD   # compare it with the code from whoever supplies Brigalow
    ```

    Get that code by another route, such as a phone call. If it’s different, stop: the copy isn’t the one that was tested.

    **From version 1.110 on,** also run `python3 -I -B scripts/release_files.py check`. It compares every file with a list of checksums, finds added ones, and ends with a second code to compare in the same call.

4.  Open a working session (*Azure Deployment Guide*, section 12). Check that nothing is **Checking**. Files that wait for a reviewer can go on waiting, and so can a folder that somebody is still sending: they choose the same folder again afterwards, and it carries on.

5.  Build both images. The malware scanner and the rules that read scripts are in the second one:

    ``` bash
    az acr build --subscription "$S" -r "$R" -t brigalow:1 --platform linux/amd64 --target production --build-arg COMMIT=$(git rev-parse HEAD) .
    az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:1 --platform linux/amd64 deploy/sandbox
    ```

    Your security team may want a list of what’s in the new images. `docs/assurance/releases.md` in the source has the command.

    **If you use the Windows sandbox,** build that too, before the next step. The site only starts using a new image when `app-command` runs:

    ``` bash
    az acr build --subscription "$S" -r "$R" -t brigalow-sandbox:windows --platform windows deploy/sandbox-windows
    ```

6.  Update the database, then start the new version:

    ``` bash
    deploy --stage migrate && source "$W/app-command"
    ```

    If the update fails, the new version isn’t started. The command waits up to 12 minutes for Azure to hand over what went wrong, then shows it. Fix that and run the same line again. If it says the update may still be running, follow what it says first.

    **Always run `app-command`, and don’t type the command yourself.** Every run starts from nothing, so an option that’s left out would turn that feature off. If one was there last time and isn’t now, the command stops, says which, and changes nothing.

**Check it worked.** `/healthz` says `ok`, a harmless script gets signed (after someone approves it, if a person reads every script), a risky one waits for review, and the SIEM page says **Up to date**. If you’ve turned on Office macros or programs, the **Scripts** page still accepts them.

**For about a day after upgrading from 1.102 or earlier,** folders with files that aren’t signed may say that an older version checked some of the others. Brigalow reads signed files again within about a day, and that goes away by itself. A reviewer can have it done sooner (*User Guide*, guide 12). If it’s still there after two days, look at when a file was last **Checked again** on its page, and see *When something goes wrong*.

**If the new version doesn’t start,** the command says so after five minutes. Azure keeps the old one running, with its old settings. **Don’t leave it like that if the upgrade changed the database,** because the old version can’t start again once it stops. Look at the messages in Log Analytics, fix the setting and run `app-command` again.

**What going back keeps, and what it doesn’t.** Read this before you upgrade, so that nothing surprises you:

|  | If no version in between changes the database | If one does |
|----|----|----|
| Files, decisions, folders and the audit log | All kept, including what happened on the new version | Everything since the upgrade is lost from Brigalow. Your SIEM still has the log |
| Files waiting for a reviewer | Still waiting, and can be decided on either version | As they were when you upgraded |
| Files waiting for a service that’s away | Going back to 1.92 or earlier, they fail. Their author uploads them again, and somebody approves them again | The same |
| PowerPoint slide shows (`.ppsm`) | 1.119 and earlier don’t know this kind. Decide on any that are waiting before you go back. Ones that are signed already still work on computers, but don’t count on downloading or checking them again there | The same |
| Messages for a webhook that haven’t arrived | Every version from 1.121 on sends them. 1.120 and earlier can’t run on this database | The ones since the upgrade are lost. 1.120 and earlier try each message once, so the other system has to look up what it missed |
| A GitHub build that has to come from a protected branch | Earlier versions check that too, with the same file. Keep using the new version’s folder for `deploy`: the older tool doesn’t know `allow_unprotected_branch`, and would put it in the rule, so that build would be refused | The same |
| A rejection that was taken back as a mistake | Before 1.97, it says **Couldn’t finish**. It can still be sent again | Lost |
| Who looks after signed files, how often owners are asked, and what they answered (from 1.121) | Kept | **Lost, and the next upgrade doesn’t bring it back.** Before you go back, open **Audit log**, search for `script.owner_changed`, and choose **Download for Excel**. It says who was given which file. Note the number of months on **Retention** too. After the next upgrade, hand the files over again (SOP 29) and set the months. The answers stay only in that download and in your SIEM, so owners are asked again |
| Roles in one project (from 1.122) | Every version from 1.122 on has them. 1.121 and earlier can’t run on this database | Going back to 1.122 or later: as they were when you upgraded, so **don’t** do SOP 34. Going back to 1.121 or earlier: **lost, and nobody with only such roles can get in.** Do SOP 34 first |
| Directory groups as approvers in a policy (from 1.123) | Every version from 1.123 on has them. 1.122 and earlier can’t run on this database | Lost, like every policy made since the upgrade, also one with a key for build records. **Put the names of the policies you used before back into the settings before you start the older version:** `--policies`, and `--program-policy`, `--macro-policy`, `projects.json` and the IDs in `pipelines.json` if you use them. Otherwise nothing can be signed |
| Projects that people can upload to besides the first one (from 1.122 of the Azure tool) | The older server takes them as they are, so nothing has to come out. Keep using the newer version’s folder for `deploy`, as in step 1: the older tool doesn’t know `--projects`. **Before 1.122 there are no teams,** so every approver, auditor and administrator sees every project’s files | The same. A project that was made since the upgrade isn’t in the copy of the database, so take it out of `projects.json` too, with `--project-gone` |
| What the newer version added, such as columns and warnings | Gone from the pages. It’s all there again when you upgrade the next time | The feature comes back with the next upgrade. What people entered in it doesn’t |

**If it runs but isn’t right, go back.** If **Overview** says that files are waiting for a service, wait until they’re signed if you can. Versions before 1.93 don’t know about waiting, so those files would fail there and need another upload and approval.

1.  Keep the new version’s folder for every `deploy` command, because the older tool may not know which database this site has. Get the version you had before in a second folder, and build both images from there (step 5):

    ``` bash
    git worktree add ../brigalow-earlier v1.82 && cd ../brigalow-earlier   # the version you had
    ```

2.  **Take out any option that the version you’re going back to doesn’t have.** It won’t start with a setting it doesn’t know. There are nine so far. (`--projects` isn’t one of them: older servers take several projects.) `--teams` came with 1.122: if you use it and you’re going back to an earlier version, do SOP 34. `--macro-policy` and `--program-policy` came with 1.121: if you use them and you’re going back to an earlier version, take them out of `app-command`, and add `--turn-off macro-policy,program-policy` for this one run, with only the ones you had. **Look at the number of approvers first.** The older version uses the review policy for every new file, so a program that needed two people may then need one. If that isn’t good enough, switch to a review policy with two approvers before you go back (SOP 7), or turn programs off. Files that already wait keep the rule they have. A second `--tsa` came with 1.120: if you have more than one and you’re going back to an earlier version, leave only the first in `app-command`, and add `--turn-off second-tsa` for this one run. `--revocation-list` came with 1.116: if you use it and you’re going back to 1.115 or earlier, take it out of `app-command`, and add `--turn-off revocation-list` for this one run. `--marking` came with 1.113: if you use it and you’re going back to 1.112 or earlier, put `--marking off` in `app-command`. `--second-person` came with 1.112: if you use it and you’re going back to 1.111 or earlier, put `--second-person off` in `app-command`. Policies that still wait aren’t used by the older version. **`--lock-after` came with 1.109, and a site installed with 1.109 or later has it even if you never typed it:** if you’re going back to 1.108 or earlier, put `--lock-after off` in `app-command`. `--gb-a-day` came with 1.88. If you use it and you’re going back to 1.87 or earlier, take it out of `app-command`, and add `--turn-off gb-a-day` for this one run.

3.  Look at the column *Changes the database?* in `docs/changes.md`, for every version after the one you’re going back to.

    - **If they all say No,** go back to the first folder and run `source "$W/app-command"`. That’s all.
    - **If you made a policy with SHA-384 or SHA-512** and you’re going back to 1.114 or earlier, treat it as a Yes, even if nobody has used that policy. Those versions can’t read it, and pages such as **Policies** would stop working.
    - **If one says Yes,** the old version can’t start on this database, so don’t try. Go back to a copy of the database from before the upgrade. Restore it to the time you noted before you upgraded and move to it, as in SOP 15. Before 1.83, Brigalow can’t mark the move in its own audit log, so write it in your change record. **Anything uploaded, decided or signed since then is lost from Brigalow,** so download the audit log first.

> **Good:** We did both on Azure on 29 December 2026. The upgrade took 3 minutes, and the site answered every check while it ran. Going back to the earlier version, on another copy of the database, took 6. On 1 January 2027 we upgraded from 1.105 to 1.114, which changes the database, in 4 minutes. The site answered all the time, and nothing was lost.

**Record.** The change number, both versions, and the result of each check.

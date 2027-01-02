# SOP 34 - Stop using teams, or go back to a version without them

| Procedure |  |
|----|----|
| Purpose | Go back to roles for the whole organisation, without locking anybody out or showing files by accident |
| Who | Administrator, and whoever runs the server |
| When | You don’t want teams any more, or you have to go back to a version before 1.122 |
| Time | 20 minutes, and the time that SOP 14 takes |

**Before you start.** Ask whoever owns the system whether everybody may see every team’s files again. That’s what a role for the whole organisation means. **If they may not, don’t give those roles back,** and accept that the people in teams can’t get in on the older version.

1.  Open **Users** and choose **Download for Excel**. **Roles in one project from groups**, **Roles in one project given in Brigalow** and **Whose files they can see** say who had which role in which project. The older version can’t tell you, and the next upgrade doesn’t bring them back if the database goes back too.
2.  Check that two administrators have that role for the whole organisation. They’re the way back in.
3.  **Take the list of groups out of the settings.** It’s `group_projects` in the identity file. On Azure, take `--teams` out of `app-command`, and add `--turn-off teams` for this one run. An older version won’t start with it.
4.  Restart Brigalow. Each person loses the roles from those groups at their next sign-in.
5.  For each person who’s allowed to see everything, tick their roles for the whole organisation on **Users**, and untick the ones in projects.
6.  **If you’re going back to an older version,** go on with SOP 14, “If it runs but isn’t right, go back”. Version 1.122 changes the database, so you need the copy from before the upgrade. That copy has the roles of that time. Compare them with your spreadsheet before you let people in: somebody you moved into a team since has their old role for the whole organisation there.

**Check it worked.** **Users** has no line about people who see every project’s files, and no section for groups of one project. On an older version, look at who’s under **Waiting for access**. Those are the people who only had roles in projects.

**If it goes wrong.** If the older version doesn’t start and its log says **invalid identity configuration**, step 3 was missed. If it says **database startup failed**, it’s on the newer database. It needs the copy from before the upgrade (SOP 14).

**Record.** The change number, the spreadsheet, and who decided that people may see everything again.

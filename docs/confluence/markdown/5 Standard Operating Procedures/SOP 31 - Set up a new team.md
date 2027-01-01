# SOP 31 - Set up a new team

| Procedure |  |
|----|----|
| Purpose | Give a team a project of its own, so that other teams don’t see its files |
| Who | Administrator, with a key custodian and whoever runs the server |
| When | A team asks, with a ticket |
| Time | 30 minutes, without the wait for a certificate |

**Before you start.** Get a list of who uploads, who approves and who checks, from the team’s manager. You need two approvers who don’t only approve each other’s files. Check that no old server is still running if you’ve just upgraded to 1.122. The *Administrator Guide*, guide 15, says what other teams can still find out. Make sure that the team knows.

1.  On **Overview**, choose **Create a project**. Note the project’s ID from its page.
2.  Choose the names of its two policies, such as `payroll-auto` and `payroll-review`.
3.  Have whoever runs the server let people upload to it. If groups give the roles, have them added in the same change.
    - **On Azure:** add the project to `projects.json`, and `--projects "$W/projects.json"` to `app-command` if it isn’t there yet. Run `source "$W/app-command"`. At the end, it prints the ID of the project’s key. **Store the private folder again,** because it has that ID now (*Azure Deployment Guide*, section 12).
    - **With Docker or Kubernetes:** add a `[[intake.bindings]]` block to `config.toml`, and restart Brigalow.
4.  Have a key custodian add the project’s key on **Keys** and load a certificate (*Administrator Guide*, guide 4). On Azure, they need the ID from step 3. Then make the two policies with that key, and exactly the names from step 2. Until the first policy is there, Brigalow doesn’t take the team’s files. With only one, files that need the other end as **Couldn’t finish**. Their **Scripts** page says both, and who has to do what.
5.  Without groups: open each person’s page on **Users**, open **Roles in one project**, and tick their roles.
6.  **On the same page, untick their roles for the whole organisation, and choose Save access.** If a group gives one, take them out of it in your sign-in service, then choose **Only sign them out**.

**Check it worked**

- On **Users**, open the line that says how many people see every project’s files. Nobody from the team has **Every file, in every project** beside their name. Nobody from the team is in one of the groups under it either, also if they haven’t signed in yet.
- **Check who has these roles** says nothing about the project, and **Policies** names nothing that’s missing.
- Somebody from the team uploads a harmless script and gets it signed. Then they upload one that needs a person, and a colleague approves it.
- They open the address of a file from another project. It says **Page not found**.

**If it goes wrong.** If people lose access that they need, give them back what they had. The spreadsheet from **Users** before the change says what that was. Nothing about their files changes.

**Record.** The ticket, the project’s name and ID, who has which role, and who checked it.

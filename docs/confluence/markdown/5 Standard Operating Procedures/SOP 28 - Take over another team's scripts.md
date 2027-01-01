# SOP 28 - Take over another team's scripts

| Procedure |  |
|----|----|
| Purpose | Give a new team what it needs when another one closes down, moves on or hands over its scripts |
| Who | An administrator, with somebody from each team |
| When | Before the old team’s people leave, if you can |
| Time | 1 hour for about 50 scripts |

Signed scripts go on working whoever leaves. **But the new team sees nothing in Brigalow at first,** because people who upload see only their own files.

**If somebody on the new team is an approver, a project administrator or an administrator,** hand them the files (SOP 29), and skip steps 4 and 5. They can open everybody’s files already, and they get the emails from then on. Nothing has to be sent again. Use steps 4 and 5 for people who only upload.

**Find out what there is**

1.  Open **Scripts**, choose **Signed files** and search for each person on the old team, for the names of their pipelines and repositories, and for a ticket number they used. For files that came with an API token, choose **See what it did** beside the token on **Users**. Choose **Download for Excel**. The columns **Approved by**, **Ticket or change number** and **Link** say who approved each script, and where it’s written down.
2.  In the spreadsheet, leave out the rows where **A newer file with this name was signed** has a date. Those are old versions.
3.  Ask the old team where each script runs, and who relies on it. Brigalow doesn’t know. `Get-SigningReport.ps1` finds copies in shared folders (*Administrator Guide*, guide 5).

**Hand over the files**

4.  Get the originals from the old team’s repository. If there isn’t one, open each script’s page and choose **Download the original**. **Do this before Brigalow deletes its copies.** The **Retention** page says when. If only a signed copy is left, the *User Guide*, guide 4, says how to turn it back into an original.
5.  Have whoever will look after them send all of them once, unchanged, with the ticket number of the handover. For many, send a folder (*User Guide*, guide 12). **Of the people who only upload, only the one who sent a script sees it and gets its emails.** If two people share the work, have both send them.
    - Harmless ones are signed by themselves, unless you’ve chosen that a person reads every one.
    - For the others, the reviewer sees **This exact file was approved before**, with who did it. **They still have to read it:** it’s a chance to ask whether anybody needs it.
    - Nothing is marked as replaced, because it’s the same version. The copies already on computers are still fine.

    From then on, they find those scripts under their own name, and get the emails about them.

**Move what isn’t a file**

6.  **Reviewers.** On **Policies**, look at **Who approves** for the ones in use. If they name people from the old team, make new policies without them (SOP 7). Do this before the builds, because a new automatic policy needs new API tokens.
7.  **Builds.** Under **Builds that need no token** and **API tokens** on the **Users** page, look for the old team’s. If its repository moves, take the old build out of `pipelines.json` and add the new one (*Administrator Guide*, guide 12). Have an administrator make new tokens, put them in place, and turn off the old ones. Blocking somebody stops theirs at once, so do this before step 8.
8.  **People.** Block everybody who has left (SOP 3). Take away roles that the others don’t need any more (SOP 2).

**Keep the evidence**

9.  The old team’s uploads, approvals and reasons stay in the audit log and on each script’s page for good, under their names. If anybody may ask about them later, put the files themselves on hold (SOP 25).

**Certificates.** The signing certificate belongs to your organisation, not to the team, so nothing changes. A script with a timestamp goes on working after the certificate ends. If your scripts don’t have timestamps, sign them again when the certificate is replaced (SOP 8).

**Check it worked.** Somebody on the new team opens **Signed files** and finds every script on the list. Their build signs one file.

**If it goes wrong.** If a script was missed, an administrator or auditor can still find it by the old team’s names, and send its original to the new team.

**Record.** The spreadsheet from step 1, the date, who handed over and who took over, and any script that nobody wanted.

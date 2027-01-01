# Solution Design 11 - Things it does by itself

Brigalow has its own scheduler, so it doesn’t need another service to remind people or update lists. What it has to do is kept in the database, so a restart loses nothing and repeats nothing.

![How a reviewer hears about a script](images/mail-flow.png)

*Figure 1. How a reviewer hears about a script*

| Job | How often |
|----|----|
| Look for emails to send, reminders that are due and warnings for administrators | Every 20 seconds |
| List the signed files whose owners have to say whether they’re still needed, if the organisation has them asked | Every hour, and when the server starts |
| Send audit entries to each SIEM | Every 5 seconds |
| Look for threat lists that are due an update | Every 30 seconds. Each list is fetched every hour unless you change it |
| Compare signed files with threat lists again | Every 30 seconds |
| Close requests nobody decided | Every second |
| Say which files are being checked, and carry on with any a restart interrupted | Every 20 seconds |
| Delete sandboxes that a restart left behind | Every 10 minutes |
| Check signed files again with the newest rules and list of malware | Every day. All of them if either has changed, or a few to find out |
| Delete files past their period, if an administrator has chosen one | Every minute |

Each email has a unique reason, such as “this reviewer, this file, 24-hour reminder”, and a reason is only ever used once. New items wait 45 seconds, so several uploads together make one email.

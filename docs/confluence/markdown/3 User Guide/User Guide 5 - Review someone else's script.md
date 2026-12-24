# User Guide 5 - Review someone else's script

## 5.1 Who this is for

Anyone with the **Approver** role. You’re the last person to look before your organisation puts its name on this script, so take the time you need.

For a Word, Excel or PowerPoint file, read guide 8 as well. For a program or installer, read guide 10.

![Reviewing a script](images/guide-review.png)

*Figure 1. Reviewing a script*

## 5.2 Open a script to review

1.  Choose **Approvals**. The orange number is how many are waiting for you.
2.  Under **Waiting for you**, choose **Review** beside one. The most urgent is first.

Some requests come from a build system that sends only a file’s fingerprint. Brigalow doesn’t have the file, so you can’t see inside it, and the checks haven’t looked at it. Check with the person who asked.

![The Approvals page](images/approvals.png)

*Figure 2. The Approvals page*

## 5.3 Read the script

![A script waiting for a decision](images/review.png)

*Figure 3. A script waiting for a decision*

1.  Look at **What the checks found**. Choose a line number to jump to that line.
2.  Read all of **Source**. Don’t stop at the lines that were flagged.
3.  If it’s very long, it’s split into pages. The bar at the bottom tells you if you’ve only seen part of it.
4.  For a very long script, choose **Download the original** and read it in an editor. It’s saved as a text file, so it can’t run by accident.

Then ask yourself:

- Do I understand what every line does?
- Is this the right person to be asking for it?
- Would I be comfortable with it running on every computer that trusts our signature?

If the answer to any of these is no, reject it or talk to the author first.

## 5.4 What to look for

| Look for | Why it matters | Ask |
|----|----|----|
| Names of servers, or `*` | It may touch more than the author meant | Which computers should this run on? |
| Deleting or overwriting | It may not be reversible | What’s the backup? Does it list what it will delete first? |
| Web addresses | What’s there can change after you approve | Can the content go in the script instead? |
| Passwords or keys | Everyone who can read the script can read them | Can it use a managed identity or a vault? |
| Services stopping or restarting | People may be using them | When will it run? |
| Text you can’t read | It may be hiding something | What does this part do, in plain words? |
| Something the ticket doesn’t mention | It may have been slipped in | Why is this here? |

## 5.5 Approve a script

1.  Choose **Approve this script** at the bottom of the screen.
2.  It’s signed in a few seconds, unless your organisation needs a second approval.

## 5.6 Reject a script

1.  Choose **Reject this script**.
2.  Type your **Reason**. Say what’s wrong and what would fix it.
3.  Choose **Reject this script** again.

The author sees your reason, your name and the time. Everyone else who can open the script can too, so don’t put anything private in it.

| Instead of | Write |
|----|----|
| “Too risky” | “It restarts the service on every server. Name the three it should run on” |
| “No” | “It deletes profiles without listing them first. Add a preview, then ask for confirmation” |

One rejection stops the request, even if someone else has approved it.

## 5.7 If you can’t see the buttons

- It’s your own script. The page says who can decide.
- Your organisation has named particular reviewers, and you aren’t one of them.
- It was blocked. Nobody can approve a blocked script.
- You’re a key custodian. Custodians can’t approve anything.

## 5.8 If you make a mistake

You can’t change a decision after it’s made.

- **You rejected the wrong script.** Ask for it to be uploaded again.
- **You approved the wrong script.** Tell your IT security team straight away. The signed copy keeps working wherever it’s been saved.

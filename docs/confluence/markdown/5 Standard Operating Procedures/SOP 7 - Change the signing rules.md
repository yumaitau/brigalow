# SOP 7 - Change the signing rules

| Procedure |  |
|----|----|
| Purpose | Change who must approve, how many, or whether timestamps are needed |
| Who | Administrator to create policies, Azure operator to switch to them |
| When | Your security team agrees to a change |
| Time | 30 minutes |

Policies can’t be edited, so you create new ones and switch to them.

**Before you start.** Open a working session and sign in to Brigalow from it, with an account that has the **Administrator** role (*Azure Deployment Guide*, section 12). This restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

1.  Choose new names. Adding the month helps, such as `scripts-auto-2027-02` and `scripts-review-2027-02`.

2.  Open **Policies** and create both, even if only one is changing (*Administrator Guide*, guide 3). For the automatic one, choose **Nobody** under **Who approves requests**. **If your site asks for a second person, wait until another administrator has confirmed both.** Uploads can’t be signed with a policy that still waits.

3.  In `$W/app-command`, set `--policies scripts-auto-2027-02,scripts-review-2027-02`. If it has `--pipelines`, put the new automatic policy’s ID in `pipelines.json` too.

    **For another rule just for programs or Office macros,** leave `--policies` as it is, and add `--program-policy programs-review` or `--macro-policy macros-review`, with the name of the policy you made. Programs need `--programs` too, and macros need `--macros`.

4.  Run it with `source "$W/app-command"`. Then replace any API tokens (*Administrator Guide*, section 12), because the old ones stop working.

5.  Delete `session.txt` and `session.json`, then store the private folder again.

**Check it worked.** Upload a harmless script and a risky one. Open the risky one and check that it needs the right number of approvals. If programs or Office macros have a policy of their own, upload one of those too. **Policies** says what each one is in use for.

**If it goes wrong.** Put the old names back in `--policies` and run it again. The old policies still exist. If you added `--program-policy` or `--macro-policy`, take it out and add `--turn-off program-policy` or `--turn-off macro-policy` for this one run. New files then use the review policy again.

**Record.** The change number, the old and new names, and who agreed.

> **Note:** Requests that were already waiting keep the rule they started with. That’s so for an easier rule and for a stricter one.

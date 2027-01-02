# 0018: Check earlier approvers again when the last approval comes

Date: 30 December 2026. Status: accepted.

## The problem

A policy can need two approvals, so that nobody can get a file signed with the help of one other person. Someone could approve a file, be taken out of the approvers' group, and still count as one of the two days later. That's a two-person rule with one valid person.

## What we chose

Brigalow can't ask the sign-in service about someone who isn't there. That needs permission to read the directory, which [decision 0017](0017-checking-access-again.md) turned down. But every sign-in already records the person's roles and the time, including a sign-in that's refused.

So when an approval would complete the number that's needed, Brigalow looks at everyone who approved earlier. Their approval stops counting if:

| Reason | In the log |
| --- | --- |
| They're blocked | `blocked` |
| They had no Approver role at their last sign-in, and an administrator hasn't given it to them | `no_role` |
| The policy goes by a directory group, and they weren't in it at their last sign-in (from 1.123) | `left_group` |
| The sign-in service last confirmed them over 12 hours ago | `not_confirmed` |

The new approval is saved and the request keeps waiting. Another approver can complete it, or the first can sign in and approve again. The first three reasons are checked again just before signing, from tables that the request's own record can't change.

Twelve hours covers two people on the same working day. A longer time would leave a leaver's approval counting overnight. A shorter one would ask people again who approved before lunch.

A command-line sign-in counts from when its token was made, not from when it's used, and never replaces a newer answer. Otherwise an old token could restart the 12 hours, or bring back a role that had been taken away.

## What we didn't choose

- **Refusing the last approval.** The file would then depend on the first approver coming back, and they may have left.
- **Failing the request.** The author would have to start again because somebody had a day off.
- **A setting for the time.** One more thing to get wrong, and a long value would quietly switch the check off.

## What's left

If someone is only removed in Entra ID and hasn't tried to sign in since, an approval they've already given can count for up to 12 hours after their last sign-in. Blocking them in Brigalow ends that at once.

## After a wait (added in 1.95)

Since 1.93, an approved upload can wait up to a day for the timestamp or signing service. The 12 hours were only looked at when the last approval came, so a leaver's approval could count for much longer.

Now the same three questions are asked again before a file that waited is signed, for one approval as well as two. If too few are left, it goes back to the reviewers, with the reason in the log and as long to decide as they had the first time. Any checks by other systems are asked again too. We didn't hold it until the approver signs in again, because they may have left. We didn't fail it either, because the author did nothing wrong. After an outage that lasts the night, reviewers have to approve some files again. That's the price of never signing on the word of somebody Brigalow can't vouch for.

## Changing your mind (added in 1.85)

At first, someone whose approval had stopped counting could only approve again or leave it. If they'd seen a problem, they had to find another approver to reject it, and sometimes there wasn't one. The same went for someone who approved a file and noticed something a minute later.

Now anyone who approved a request can reject it until the last approval comes. Decisions are still insert-only: the rejection is a row of its own in `changed_minds`, beside the approval it follows, with the time and the reason. The check just before signing reads both tables. So even someone who can rewrite the request's own record can't get it signed after that.

We didn't let people take an approval back without rejecting. It would leave a file waiting with no reason given, and nobody would know that somebody had a doubt about it.

## Taking a request back (added in 1.86)

An author who found a mistake had to ask a reviewer to reject their file, and explain why. That cost two people time, and the wrong version stayed in the queue until someone did it.

Now the person who sent a request can withdraw it until the last approval comes. It's stored as a refusal by its author in the same insert-only table as every other decision, so the check just before signing stops it too. It needed no change to the database.

- **Only a person, signed in as themselves.** An API token or a pipeline's identity is shared by many runs. One run could then quietly end what another is waiting for.
- **No fresh sign-in first,** unlike an approval. Somebody with a stolen session could stop that person's own requests, and nothing more. The author can send them again.
- **Not for administrators.** Closing someone else's request is a decision about their file, so an approver has to make it and say why.
- **The reason is optional.** Making people explain a typing mistake would only teach them to write "x".

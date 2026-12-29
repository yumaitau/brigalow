# 0017: Ask the sign-in service again before a role is used

Date: 30 December 2026. Status: accepted.

## The problem

Roles come from Entra ID groups when someone signs in, and a session lasts up to an hour. Someone taken out of the approvers' group could go on approving until it ended.

## What we chose

Before a decision, and before anything that gives someone or something more, Brigalow needs an answer from the sign-in service that's under five minutes old. If it doesn't have one, it keeps what the person sent in memory and sends their browser through the ordinary sign-in. If the same account comes back with every role it had, Brigalow sends the request again with a new session. Otherwise it's thrown away.

There are two parts, and only the second one is a control. The first keeps the request and brings the browser back, so that nobody has to type anything twice. The second is in each action: it refuses with 428 unless the session's answer is recent. A request that's written so that the first part doesn't recognise it is refused by the second.

The new session keeps the old one's CSRF value, so pages open in other tabs still work. One request waits for each person, for up to 15 minutes.

Blocking, signing out, stopping a file, disabling a key and turning off deletion never wait, because the sign-in service may be what's broken.

## What we didn't choose

- **Asking Microsoft Graph who's in each group.** It would work without the browser, and just before signing too. But it needs `GroupMember.Read.All` or similar, which lets Brigalow read every group in the organisation. The installation asks for `openid profile` and nothing else, and that's worth keeping.
- **A refresh token.** It needs `offline_access`, and Brigalow would have to keep something that works for weeks.
- **Shorter sessions.** People would be interrupted while they read, and a former approver would still have a few minutes.

## What's left

- The API's routes for keys, policies and API tokens don't ask again. The installation uses them before anyone has a role on the website, with a token from the Azure CLI that may be older than five minutes. They still check the role, and none of them approves a file.
- Microsoft can take a few minutes to notice a change to a group.
- Brigalow can't ask about an approver who isn't there. So when a file needs two approvals, the first approver is checked when they approve, and not again when the second one does. If they've been blocked in Brigalow since, their approval doesn't count.
- Reading isn't checked again until the session ends.
- What's waiting is lost if Brigalow restarts in that moment. The person is told to look before they try again.

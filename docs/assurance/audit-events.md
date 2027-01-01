# Audit events

What Brigalow writes in its audit log, and sends to your SIEM. How to connect one is in [the SIEM guide](../guides/siem.md).

## Every event has

| Field | What it is |
| --- | --- |
| `TimeGenerated` | When it happened, in UTC, by the database server's clock |
| `Product` | `Brigalow` |
| `Organisation` | The organisation's ID |
| `Seq` | The event's number. There are no gaps, so a missing number means something is missing |
| `Actor`, `ActorName`, `ActorLogin` | Who did it. `Actor` is the ID from your identity provider and never changes. It starts with `api:` for an API token, and is `system` for Brigalow itself. A build has its identity instead |
| `Action` | What happened |
| `Subject` | What it happened to: a file, a key, a person or the organisation |
| `Details` | The rest, which depends on the action |
| `PrevHash`, `EntryHash` | Link the event to the one before |

`Details.network_address` is where the request came from, if the site is set up for that. It's the address your front door saw, so behind your own proxy it's the proxy's. Work that Brigalow does by itself has none.

`Details.timestamp_service`, on `request.signed`, is the timestamp service that was used. `Details.timestamp_untrusted`, on `request.signed`, `request.failed` or `request.waiting`, lists any that sent an answer that couldn't be trusted. Neither is there if it doesn't apply, or on entries from before 1.120.

**What's missing:** Brigalow's version, and a number that ties together the events of one request. Use `Subject` to follow one file.

**Did it work?** There's no separate field. An action that ends in `refused`, `denied`, `failed` or `rejected` didn't. Anything else did what it says. For a decision, `Details.decision` says which.

## What it's worth being told about

| Action | Why |
| --- | --- |
| `settings.changed` | The server's rules changed, such as what's signed without a person. `Details.now.group_projects` lists the groups that give a role in one project, if there are any |
| `policy.created` | Somebody made a rule for signing. `Details.name` says which, and `Details.approvals` how many people have to approve. Look for `0`. Entries from before 1.119 don't have those two. `Details.proposed_by` is there if a second person confirmed it |
| `policy.proposed`, `policy.proposal_removed` | A rule that waits for a second administrator, or one that nobody will use |
| `key.activated`, `key.disabled` | A key can sign now, or can't any more |
| `key.certificate_revoked` | The certificate authority has revoked a signing certificate, and Brigalow turns the key off. Only if the site checks for that |
| `access.changed` | Somebody's role for the whole organisation changed, or what they can upload, or they were blocked. `Details.was` says what it was. A change to only their roles in projects doesn't write one |
| `access.projects_changed` | Somebody got or lost a role in one project. `Details.roles` and `Details.was.roles` list each role with the project's ID and name. Roles from a group aren't there. If somebody's other roles changed in the same save, there's an `access.changed` just before it |
| `access.refused` | Somebody who's blocked or has no role tried to get in |
| `access.denied` | Somebody tried something and was refused. Usually their role doesn't allow it. It can also be a form from an old tab, or a file that's blocked. `Subject` is the kind of page. Once an hour for each person and kind of page, and 10 an hour for each person |
| `access.sign_in_failed` | A sign-in came back and couldn't be finished. Once an hour for each address |
| `access.denials_suppressed`, `access.sign_ins_suppressed`, `pipeline.refusals_suppressed` | There were more than 50 in an hour. Somebody may be trying things, or hiding one |
| `credential.issued` with `Details.kind` of `api` | A new API token |
| `retention.changed`, `script.hold_ended` | Files can be deleted sooner |
| `review.period_changed` | How often owners are asked whether their signed files are still needed. `Details.months` is empty if nobody is asked any more |
| `script.owner_changed` | An administrator gave a signed file to somebody. `Details.was` has the old owner, and is empty if there wasn't one |
| `script.still_needed` | An owner said that a signed file is still needed. `Details.reason` has why, and `Details.next` when it's due again |
| `script.stopped`, `script.found_later` | Somebody stopped a signed file, or a later check found something in it |
| `notification.failed` | A message to your other system was given up. `Details.reason` says why, and `Details.tries` how often it was tried. There's nothing while it's still being tried |
| `pipeline.refused` with `ref_protected` in `Details.claims` | A build came from a branch or tag that nothing protects. Somebody may have taken the protection away |
| `pipeline.refused` with `token_revoked` or `owner_blocked` | Somebody used a token that should be gone |

## What isn't logged

- Opening a page, or reading through the API.
- A sign-in that fails at your identity provider, or that never comes back.
- The second and later refusals of the same kind in an hour.

## What's never in an event

File contents, passwords, keys and tokens. File names, ticket numbers and reasons are there as people typed them, so tell people not to put anything sensitive in those.

## Samples

Made-up people, and real hashes: each `PrevHash` is the `EntryHash` of the one before. A test checks the fields and the hashes. What's in `Details` is an example.

<!-- samples -->
### Somebody signs in

```json
{
  "Action": "credential.issued",
  "Actor": "alex",
  "ActorLogin": "alex@agency.example",
  "ActorName": "Alex Example",
  "Details": {
    "kind": "session"
  },
  "EntryHash": "f94484977aef7c5c56a45a18731c723050fbf5bc4326151bc938a0300d42fdaa",
  "Organisation": "5f0c0000-0000-4000-8000-000000000001",
  "PrevHash": "0000000000000000000000000000000000000000000000000000000000000000",
  "Product": "Brigalow",
  "Seq": 1,
  "Subject": "5f0c0000-0000-4000-8000-000000000003",
  "TimeGenerated": "2027-01-01T00:00:00.000Z"
}
```

### Somebody without a role tries to sign in

```json
{
  "Action": "access.refused",
  "Actor": "jo",
  "ActorLogin": "jo@agency.example",
  "ActorName": "Jo Example",
  "Details": {
    "reason": "no_role"
  },
  "EntryHash": "887ab929d2f90b4cc15d036f7846de86001fc07eff188d3260e7960dff5794e1",
  "Organisation": "5f0c0000-0000-4000-8000-000000000001",
  "PrevHash": "f94484977aef7c5c56a45a18731c723050fbf5bc4326151bc938a0300d42fdaa",
  "Product": "Brigalow",
  "Seq": 2,
  "Subject": "jo",
  "TimeGenerated": "2027-01-01T00:01:01.007Z"
}
```

### A setting changes

```json
{
  "Action": "retention.changed",
  "Actor": "priya",
  "ActorLogin": "priya@agency.example",
  "ActorName": "Priya Example",
  "Details": {
    "other_days": 30,
    "signed_days": 365,
    "starts_at": 1798848000,
    "was": {
      "other_days": null,
      "signed_days": null
    }
  },
  "EntryHash": "a26c24e6f2bae0e3ca1ee2cd67da17cc02d6d86f4f2a8685f8648546ab61585c",
  "Organisation": "5f0c0000-0000-4000-8000-000000000001",
  "PrevHash": "887ab929d2f90b4cc15d036f7846de86001fc07eff188d3260e7960dff5794e1",
  "Product": "Brigalow",
  "Seq": 3,
  "Subject": "5f0c0000-0000-4000-8000-000000000001",
  "TimeGenerated": "2027-01-01T00:02:02.014Z"
}
```

### Somebody gets another role

```json
{
  "Action": "access.changed",
  "Actor": "priya",
  "ActorLogin": "priya@agency.example",
  "ActorName": "Priya Example",
  "Details": {
    "blocked": false,
    "file_types": null,
    "roles": [
      "approver"
    ],
    "sessions_ended": 1,
    "was": {
      "blocked": false,
      "file_types": null,
      "roles": []
    }
  },
  "EntryHash": "9d820271b91362c41ea1f7a41941b1d0a18d7bfc81914c7447e8dc00b32c8e95",
  "Organisation": "5f0c0000-0000-4000-8000-000000000001",
  "PrevHash": "a26c24e6f2bae0e3ca1ee2cd67da17cc02d6d86f4f2a8685f8648546ab61585c",
  "Product": "Brigalow",
  "Seq": 4,
  "Subject": "alex",
  "TimeGenerated": "2027-01-01T00:03:03.021Z"
}
```

### Somebody downloads a list

```json
{
  "Action": "export.made",
  "Actor": "priya",
  "ActorLogin": "priya@agency.example",
  "ActorName": "Priya Example",
  "Details": {
    "file": "brigalow-users.csv",
    "sha256": "9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c"
  },
  "EntryHash": "2dbc770b65e23bd4f34a6879c50823997b2c6de1e2e8d21ef80453f12b5643e6",
  "Organisation": "5f0c0000-0000-4000-8000-000000000001",
  "PrevHash": "9d820271b91362c41ea1f7a41941b1d0a18d7bfc81914c7447e8dc00b32c8e95",
  "Product": "Brigalow",
  "Seq": 5,
  "Subject": "5f0c0000-0000-4000-8000-000000000001",
  "TimeGenerated": "2027-01-01T00:04:04.028Z"
}
```

### A reviewer decides

```json
{
  "Action": "approval.decided",
  "Actor": "alex",
  "ActorLogin": "alex@agency.example",
  "ActorName": "Alex Example",
  "Details": {
    "decision": "approve",
    "reason": null
  },
  "EntryHash": "8535cefd6a6c4da044625e0c0f13dadb364505e5acf83250bb1fabc6ef56d18d",
  "Organisation": "5f0c0000-0000-4000-8000-000000000001",
  "PrevHash": "2dbc770b65e23bd4f34a6879c50823997b2c6de1e2e8d21ef80453f12b5643e6",
  "Product": "Brigalow",
  "Seq": 6,
  "Subject": "5f0c0000-0000-4000-8000-000000000002",
  "TimeGenerated": "2027-01-01T00:05:05.035Z"
}
```
<!-- end of samples -->

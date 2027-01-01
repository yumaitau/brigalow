# Send the audit log to your SIEM

Brigalow can send every audit log entry to Splunk, Microsoft Sentinel, or anything that accepts syslog or HTTPS. You can send to more than one.

It starts with the first entry ever made, and only moves on once your SIEM accepts an entry. If the SIEM is down, Brigalow keeps trying and catches up later. An entry can arrive twice, but is never skipped. `Seq` is unique within your organisation, so use it to remove repeats.

## See whether it's working

Administrators and auditors have a page for it in the menu, called **Sentinel**, **Splunk** or **SIEM** depending on what you've connected. It shows whether every entry has arrived and, if not, why and since when. Administrators can choose **Send a test entry** to check the whole path. The page also has searches to paste into Sentinel or Splunk.

![The Sentinel page. It says every entry has been sent, and has searches to paste into Sentinel](../documents/images/siem.png)

## Splunk

1. In Splunk, create an HTTP Event Collector token with **indexer acknowledgement** turned off.
2. Save the token in a file only Brigalow can read (mode `0600`).
3. Add this to Brigalow's configuration and restart it:

```toml
[[siem]]
org = "<organisation UUID>"
name = "Splunk"

[siem.to]
kind = "splunk"
url = "https://splunk.example:8088/services/collector/event"
token_file = "/run/brigalow/splunk-token"
tls_ca_file = "/run/brigalow/splunk-ca.pem"   # only if your own CA issued its certificate
```

Entries arrive with source type `brigalow:audit`. To find rejections:

```
sourcetype="brigalow:audit" event.Action="approval.decided" event.Details.decision="deny"
```

## Microsoft Sentinel

If Brigalow runs in Azure from our templates, add `--sentinel` when you run the `app` stage. There's no password or key: Brigalow signs in as its own managed identity.

Entries go through two Azure resources, which the template makes for you:

1. **A data collection endpoint** (`brigalow-dce`), the address Brigalow sends to, over HTTPS.
2. **A data collection rule** (`brigalow-audit-log`), which checks who's sending and puts entries in a table called `Brigalow_CL`. Only Brigalow's identity is given permission to use it.

The endpoint has a public address, but it refuses anyone without that permission. To take it off the internet as well, add it to an Azure Monitor Private Link Scope and set its public network access to **Disabled**. That affects how everything on the same network reaches Azure Monitor, so plan it with your network team.

Then turn on Microsoft Sentinel for that workspace. To find rejections:

```kusto
Brigalow_CL
| where Action == "approval.decided" and Details.decision == "deny"
| project TimeGenerated, ActorName, Reason = tostring(Details.reason), Subject
```

To find build pipelines that were refused, and why:

```kusto
Brigalow_CL
| where Action startswith "pipeline."
| project TimeGenerated, Action, Actor, Reason = tostring(Details.reason), Details
```

A single refusal is usually a mistake in a pipeline. An alert is worth having for `token_revoked`, which means someone used a token after it was turned off, and for `pipeline.refusals_suppressed`, which means more than 50 in an hour.

To use a workspace you already have, such as your security team's, add `--sentinel-workspace "<the workspace's ID>"` beside `--sentinel`. It has to be in the same region as Brigalow, and the same Entra ID tenant. You need the **Log Analytics Contributor** role on the workspace itself. "Use your security team's workspace" in the [Azure guide](../documents/source/azure/01-guide.md) has the steps. This option is written and the template compiles, but nobody has deployed it in Azure yet.

The tool writes these settings for you. If you write your own, the endpoint and the rule's ID are the outputs of [`sentinel.bicep`](../../deploy/azure/sentinel.bicep):

```toml
[siem.to]
kind = "sentinel"
endpoint = "https://<data collection endpoint>.australiaeast-1.ingest.monitor.azure.com"
rule_id = "dcr-<id>"
stream = "Custom-Brigalow"
client_id = "<client ID of Brigalow's managed identity>"
```

## Syslog

For QRadar, ArcSight, LogRhythm and most others. Messages follow RFC 5424 with JSON inside, and always use TLS.

```toml
[siem.to]
kind = "syslog"
host = "siem.example"
port = 6514
tls_ca_file = "/run/brigalow/siem-ca.pem"
```

Syslog sends no receipts. If your SIEM accepts a message and then loses it, Brigalow can't tell. Use Splunk, Sentinel or HTTPS if you need that certainty.

## Anything else

`kind = "https"` posts a JSON list of entries to `url` with `Authorization: Bearer <token>`. Any 2xx answer means accepted. Service desk tools such as ServiceNow and Jira can receive this through an integration platform: match on `Action`, and on `Details.reference` for the ticket number someone typed when uploading. For a program or installer, `Details.origin` is what they said about where it came from.

We [tested this with real Azure logs](../proof/operations/README.md). In [a later test](../proof/windows-lab/README.md), all 431 audit entries reached Microsoft Sentinel with the same hashes. Splunk, HTTPS and syslog have been tested against a local stand-in, so check your own connection when you set it up.

## What's in an entry

| Field | Meaning |
| --- | --- |
| `TimeGenerated` | When it happened, in UTC |
| `Seq` | Entry number, with no gaps |
| `Actor`, `ActorName`, `ActorLogin` | Who did it. `Actor` never changes; names can |
| `Action` | What they did, such as `script.uploaded`, `approval.decided` or `access.changed`. `access.projects_changed` is a role in one project. `retention.changed` means someone chose how long to keep files, and `script.deleted` is one file going at the end of its period. `pipeline.refused` is a build pipeline that wasn't let in. The ones that start with `script.` cover every kind of file, including Office files, programs and installers |
| `Subject` | What they did it to |
| `Details` | More about it, such as file names, ticket numbers, where a program came from and reviewers' reasons. `Details.build` is what the build system vouches for about a file that a build sent: its `system`, `repository`, `ref`, `ref_type`, `ref_protected`, `commit`, `environment`, `workflow`, `workflow_file`, `pipeline` and `run`. For GitLab, the workflow file is in `workflow_file` and `workflow` is empty. It never has the file itself. An entry about a file that was signed before a threat list named it includes the address that matched |
| `Details.network_address` | Where the request came from, if the site is set up to record that |
| `PrevHash`, `EntryHash` | Links each entry to the one before, so an edited entry shows, and so does a gap in the middle |

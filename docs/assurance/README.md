# Assurance folder

For whoever has to decide whether an organisation can use Brigalow: a security team, an assessor or a system owner. You can copy from these pages into your own system security plan.

**Brigalow isn't certified, and nobody outside the project has assessed or tested it.** These papers say what it does, how we know, and what you have to do yourself. An organisation authorises its own system.

They describe version 1.122, and were checked against its source on 2 January 2027.

| | Paper | |
| --- | --- | --- |
| 1 | What Brigalow is, and isn't | [Introduction](../../README.md), [scope](../product/scope.md) |
| 2 | Security design, data flows and trust boundaries | [Security](../documents/Brigalow-Security.pdf), [Solution Design](../documents/Brigalow-Solution-Design.pdf), [every connection](connections.md) |
| 3 | Threat model | [Security](../documents/Brigalow-Security.pdf), sections 4 and 5. The [longer one](../threat-model.md) is for developers, and keeps its history |
| 4 | Hardening guide | [Hardening](hardening.md) |
| 5 | Who is responsible for what | [Responsibilities](responsibilities.md) |
| 6 | ISM mapping | [ISM, December 2026](ism-mapping.md), [ASD Essentials](../compliance/asd-essentials.md), [Essential Eight](../compliance/essential-eight.md) |
| 7 | Installing without internet, upgrading, going back, removing | [Operations](operations.md#install-upgrade-go-back-remove) |
| 8 | Backup, recovery and measured times | [Operations](operations.md#when-something-fails), [SOP 15](../documents/Brigalow-Standard-Operating-Procedures.pdf) |
| 9 | Audit events | [Audit events](audit-events.md), [connecting your SIEM](../guides/siem.md) |
| 10 | Cryptographic inventory | [Cryptography](cryptography.md) |
| 11 | Software inventory and checking a release | [Checking a release](releases.md), [notices for every library](../../crates/brigalow-server/static/notices.txt) |
| 12 | Accessibility | [Report against each criterion](accessibility.md), [what we fixed](../compliance/accessibility.md) |
| 13 | Known limits | [Known limits](known-limits.md) |
| 14 | Scope for an outside security test | [What to test, and what to agree first](test-scope.md). No outside company has tested Brigalow yet |
| | Getting ready for that test | [Build an installation to test](review-environment.md), [the evidence pack for one version](evidence-pack.md), [a list for findings](findings-tracker.csv) |
| 15 | Test evidence | [Test Evidence](../documents/Brigalow-Test-Evidence.pdf), [raw results](../proof), [acceptance tests](../acceptance-tests.md) |

To report a flaw, see the [security policy](../../SECURITY.md).

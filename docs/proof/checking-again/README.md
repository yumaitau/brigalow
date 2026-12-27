# The first daily check on the test site

Brigalow looks again each day at the files it has signed. [Decision 0011](../../decisions/0011-checking-again.md) explains why, and how it decides.

We released it to our test site in Azure Australia East early on 26 December 2026. The first check started by itself within minutes.

| | Files |
|---|---|
| Signed by then | 304 |
| Signed without a person reading them | 295 |
| **Now need a reviewer** | **1** |
| Now blocked | 0 |

![The Overview page says a file needs a reviewer](overview.png)

![The one file that needs a reviewer](needs-a-reviewer.png)

## Was it right?

Yes. Before the release we checked the same scripts another way, by running the new rules over them on our own computer. That found the same script and no others.

The script is one of our own tests. It asks PowerShell which language mode it's in, and that uses parts of PowerShell the older rules didn't look for. It's harmless, but a person should read it, and now the site says so.

![What Brigalow found, and on which line](file.png)

It's still signed, and people can still download it. That's deliberate: a stricter rule isn't a reason to stop everyone's work.

## A day later

Each file's page now says when it was last checked. On 27 December 2026 we read that from all 315 signed files. Every one had been checked again within the last 21 hours, and nothing new was found. The same script still needs a reviewer.

## What only the automated tests show

Nothing on the site was harmful, so these come from the [acceptance tests](../../acceptance-tests.md), AT-AGN-01 and AT-AGN-02:

- blocking a signed file that turns out to be malware
- a reviewer saying a file is fine, or stopping it
- a check that fails part way
- 125 files in one real sandbox, which took 11 seconds.

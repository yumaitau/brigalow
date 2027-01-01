# Security policy

## Reporting a vulnerability

The code is on Entire, but we still take reports on GitHub, where they stay private. [Report a vulnerability](https://github.com/yumaitau/brigalow/security/advisories/new). If GitHub doesn't show you that page, tell whoever supplied Brigalow to you, privately. Please don't open a public issue for security problems.

We'll acknowledge reports within five business days.

## What's been tested

We've tested Brigalow from upload to signed file on a real Azure deployment. We then used the signed scripts, Office macros, programs and installers [on Windows](docs/proof/windows-lab/README.md), and checked what happens to unsigned and altered ones. Windows stops altered programs only if you turn on App Control.

GitHub's computers run the unit tests, the [acceptance tests](docs/acceptance-tests.md), the sandbox tests and fuzzing before a change reaches `main`. The [evidence](docs/proof) says what we did and what happened, and the [threat model](docs/threat-model.md) says what Brigalow protects against and what it doesn't.

**No outside company has tested its security yet,** and it isn't certified under any scheme. Arrange an independent test of your own set-up before you rely on it.

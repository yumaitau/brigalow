# Security policy

## Reporting a vulnerability

Open a private security advisory on this repository (Security tab, "Report a vulnerability"). Please don't open a public issue for security problems.

We'll acknowledge reports within five business days.

## What's been tested

We've tested Brigalow from upload to signed file on a real Azure deployment. We then used the signed scripts, Office macros, programs and installers [on Windows](docs/proof/windows-lab/README.md), and checked what happens to unsigned and altered ones. Windows stops altered programs only if you turn on App Control.

GitHub runs the unit tests, the sandbox test and fuzzing on every change. We run the full [acceptance tests](docs/acceptance-tests.md) ourselves. The [evidence](docs/proof) says what we did and what happened, and the [threat model](docs/threat-model.md) says what Brigalow protects against and what it doesn't.

**No outside company has tested its security yet,** and it isn't certified under any scheme. Arrange an independent test of your own set-up before you rely on it.

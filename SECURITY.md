# Security policy

## Reporting a vulnerability

Open a private security advisory on this repository (Security tab, "Report a vulnerability"). Please don't open a public issue for security problems.

We'll acknowledge reports within five business days.

## What's been tested

We've tested Brigalow from upload to signed script on a real Azure deployment, and checked on Windows that signed scripts run and changed ones are refused. Every change also has to pass the [acceptance tests](docs/acceptance-tests.md). The [evidence](docs/proof) says what we did and what happened, and the [threat model](docs/threat-model.md) says what Brigalow protects against and what it doesn't.

**No outside company has tested its security yet,** and it isn't certified under any scheme. Arrange an independent test of your own set-up before you rely on it.

# Solution Design 13 - Running it day to day

| If this fails | What happens | Is anything signed wrongly? |
|----|----|----|
| Brigalow restarts while it’s checking a file | The new copy starts the checks again from the beginning. After a crash, that takes about two minutes. A file cut off three times is marked **Couldn’t finish**, in case it’s the cause | No |
| Brigalow restarts while something waits for approval | Nothing is lost | No |
| The connection drops while the HSM is signing | The file couldn’t finish, and it isn’t tried again | No. The vault’s log may show an extra signature |
| A sandbox doesn’t start, or fails during a check | Brigalow tries again in a new one. If that doesn’t work either, the file couldn’t finish | No |
| The timestamp service doesn’t answer | Brigalow asks up to four times within a minute. Then the file couldn’t finish | No |
| The database stops | The site is down | No |
| The SIEM stops | Entries wait and catch up later | No |

**Speed.** On Azure, small scripts usually finished in one to two minutes, most of which is starting the container. Programs and installers are checked one at a time, so several together take longer.

**One copy only.** Sign-ins that are partway through are kept in memory, so two copies would confuse them. An upgrade interrupts anyone who is signing in at that moment.

**Health.** `/livez` says the program is running. `/healthz` also checks the database and the signing key.

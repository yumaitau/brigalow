# Solution Design 13 - Running it day to day

| If this fails | What happens | Is anything signed wrongly? |
|----|----|----|
| Brigalow restarts while it’s checking a file | The file says **Checking** until 30 minutes after the upload, then **Couldn’t finish**. The person uploads it again | No |
| Brigalow restarts while something waits for approval | Nothing is lost | No |
| The connection drops while the HSM is signing | The file couldn’t finish, and it isn’t tried again | No. The vault’s log may show an extra signature |
| The sandbox can’t start | The file couldn’t finish | No |
| The database stops | The site is down | No |
| The SIEM stops | Entries wait and catch up later | No |

**Speed.** On Azure, small scripts usually finished in one to two minutes, most of which is starting the container. Programs and installers are checked one at a time, so several together take longer.

**One copy only.** Sign-ins that are partway through are kept in memory, so two copies would confuse them. An upgrade interrupts anyone who is signing in at that moment.

**Health.** `/livez` says the program is running. `/healthz` also checks the database and the signing key.

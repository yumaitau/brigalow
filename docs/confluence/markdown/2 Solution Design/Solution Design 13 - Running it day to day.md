# Solution Design 13 - Running it day to day

| If this fails | What happens | Is anything signed wrongly? |
|----|----|----|
| Brigalow restarts while it’s checking a file | The new copy starts the checks again from the beginning. After a crash, that takes about two minutes. A file cut off three times is marked **Couldn’t finish**, in case it’s the cause | No |
| Brigalow is told to stop while somebody is uploading | It gives requests that are under way 8 seconds, then hands over its work and stops. An upload cut off has to be sent again, and nothing of it is kept | No |
| Brigalow restarts while something waits for approval | Nothing is lost | No |
| Brigalow stops during the first try to sign an approved file | An upload is tried once more, about ten minutes later. If that’s cut off too, it couldn’t finish, in case it’s the cause. A fingerprint fails, because the build can ask again | No. The vault’s log may show an extra signature |
| The connection drops while the HSM is signing | An uploaded file waits, and Brigalow signs it again later. A fingerprint fails, because the build can ask again | No. Nobody gets the first signature, but the vault’s log may show it |
| Somebody turns off one project’s key in the vault | That project’s files wait for up to 24 hours, and its pages say why. The other projects go on signing, also after a restart. With only one project, Brigalow doesn’t start until the key is on again or taken out of the settings | No. Nothing is signed with another key instead |
| A sandbox doesn’t start, or fails during a check | Brigalow tries again in a new one. If that doesn’t work either, the file couldn’t finish | No |
| Your own HSM restarts, or the network to it breaks | Brigalow connects again by itself, with at least five seconds between tries. If the HSM refuses the PIN, it stops after one try so that the account isn’t locked, and a person has to put the PIN right and restart Brigalow. If the HSM doesn’t say why a login failed, it waits longer each time and stops after five. Tried with a software HSM only | No |
| The timestamp service or the HSM doesn’t answer | Brigalow asks the next timestamp service, if you’ve named more than one, and asks the one that failed last for five minutes. If none answers, it asks them all up to four times within a minute. Then an uploaded file waits, with its approval, and Brigalow tries again: after half a minute at first, and up to ten minutes apart later. It checks that a timestamp service is back before it uses the key again. New work is signed before files that have waited. A person can stop it while it waits. Before it’s signed, everyone who approved it is checked again, and if too few are left it goes back to the reviewers. After 24 hours the file couldn’t finish. A fingerprint that a build sent to be signed doesn’t wait, because the build can ask again | No. The vault’s log may show an extra signature |
| The database stops | The site is down | No |
| The SIEM stops | Entries wait and catch up later | No |

**Speed.** On Azure, small scripts usually finished in one to two minutes, most of which is starting the container. Programs and installers are checked one at a time, so several together take longer.

**One copy only.** Sign-ins that are partway through are kept in memory, so two copies would confuse them. An upgrade interrupts anyone who is signing in at that moment.

**Health.** `/livez` says the program is running. Azure sends people to the site while it does. `/healthz` also checks the database and the signing key, so watch that one. It also says if one project’s key is off in the vault while the others work. Brigalow doesn’t answer at all until it has reached the database and the vault.

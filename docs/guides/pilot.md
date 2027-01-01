# Run a pilot

> **Draft, waiting for marketing sign-off.** Nobody has approved this page for customers yet. Don't send it, or copy from it into an offer, a slide or a website, until somebody has. The part [for whoever offers a pilot](#for-whoever-offers-a-pilot) needs it most.

Try Brigalow with a few real scripts and a few real people before you decide. This is for a government agency, a council or a managed service provider that signs its own PowerShell scripts and Office macros, so that Windows can refuse the rest.

It takes about six weeks. Most of that is waiting for a certificate, and watching how people get on.

**A pilot shows whether Brigalow suits you.** It doesn't approve it for your information, and it isn't a security test. **No outside company has reviewed or tested Brigalow's security yet,** and it isn't certified or assessed under any scheme. Read the [known limits](../assurance/known-limits.md) before you agree to a pilot, and not after.

## What's in it, and what isn't

| In | Out |
| --- | --- |
| One installation in your own Azure subscription, in an Australian region | Running it for you afterwards |
| Up to 10 people, and up to 20 test computers | Every computer you have |
| PowerShell scripts your own staff wrote | Scripts from suppliers that are signed already |
| Macros in Excel files, if you use them | Word and PowerPoint in Microsoft 365 Apps. We've proven Excel there, and not those two yet |
| One certificate from **your own** certificate authority, or one made for the test | Certificates that every Windows computer trusts by itself |
| Windows asking for a signature, on the test computers only | App Control for the whole organisation |
| Backup, restore and removal, tried once | A second server, which Brigalow doesn't support, or a network without internet, which needs [other steps](offline.md) |

If you need something from the right-hand column, say so first. It changes the plan.

## Who you need

| Person | For | Time |
| --- | --- | --- |
| Somebody who decides at the end | The start, week 3 and the end | 3 hours |
| An Azure administrator | The installation | 1 day |
| Whoever runs sign-in (Entra ID) | Groups and the app registration | 2 hours |
| Whoever runs your certificate authority | One code signing certificate | 2 hours, and however long your process takes |
| A Windows administrator who knows App Control, or has time to learn it | The rules on the test computers, in Group Policy or Intune | 3 days |
| 2 to 4 people who write scripts | Sending what they really use | 1 hour a week |
| At least 2 people who can judge a script | Approving | 2 hours a week |
| Your security team | Reading the assurance folder, and the log | 1 day |

Nobody can approve a file they sent, so you need at least two people who can approve.

## What you have to provide

| You provide | Where it's explained |
| --- | --- |
| An Azure subscription, with somebody who is **Owner** of it | [Azure setup](azure-setup.md#before-you-start) |
| Microsoft Entra ID, with multi-factor authentication | The *Azure Deployment Guide*, section 7 |
| A root certificate, and later one code signing certificate, from your own authority | [Get a signing certificate](signing-certificate.md) |
| Up to 20 Windows computers, with Group Policy or Intune | The *Administrator Guide*, guide 9 |
| 20 to 50 scripts that are in use, with passwords taken out | [Find out what's signed](signing-report.md) |
| A SIEM, or a Log Analytics workspace | [Connect your SIEM](siem.md) |

**Ask your authority early whether its own certificates use RSA or elliptic curves.** Brigalow's certificate uses an RSA key. Microsoft says that App Control's rules for who signed a file [only work with RSA](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create). We've only tried it with RSA all the way up. If your authority uses elliptic curves, try one signed file with App Control in week 2, before you plan around it.

## Before you start

- [ ] Somebody has said in writing what "it worked" means. The table under [How you'll know](#how-youll-know) is a start
- [ ] Your security team has read the [assurance folder](../assurance/README.md)
- [ ] You've chosen scripts for the test: 20 to 50 that are in use, with at least five that change or delete something
- [ ] The test computers are ones you can afford to break for a day
- [ ] You know who pays for Azure, and the end date is in their calendar
- [ ] You have a way back: how to take the Windows policy off again

## The plan

### Week 1: install

1. Run the [signing report](signing-report.md) on the shares where your scripts are, and keep the result. It's the "before" that you compare with at the end.
2. On the first day, ask your certificate authority for its root certificate, and tell it that a request is coming ([how](signing-certificate.md)). The root has to be in place before step 4 of the setup guide. Without it, the tool makes a throwaway authority.
3. Install the version **before** the newest one, so that there's an upgrade to try in week 6.
4. Follow the [Azure setup guide](azure-setup.md) as far as sending the certificate request, in step 7. Write down the times, and everything you had to ask about.
5. Decide about timestamps. **Without them, signed files stop working when the certificate ends.**
6. If you'll try macros, add `--macros` in step 6 of that guide. It's off otherwise.
7. Look at the two settings that new sites should think about: a [marking](../documents/source/admin-guide/01-access.md#a-protective-marking), if you use them, and [a second person](../documents/source/admin-guide/01-access.md#two-people-for-policies-and-keys), if you have enough people.

### Week 2: the certificate and the first file

1. Load the certificate, and make the two policies.
2. Sign one harmless script, and check its signature on a test computer.
3. Send the audit log to your SIEM ([how](siem.md)).

### Weeks 3 and 4: real scripts

1. Writers send the scripts they chose. Reviewers decide. Nobody gets help that isn't in the guides.
2. Put the signed copies where the scripts are used from.
3. On the test computers, only record what Windows would stop, with App Control in audit mode (*Administrator Guide*, "Step 3. Watch first"). You design that policy yourself, and PowerShell's own `AllSigned` can't only record.

**Stop here and talk.** If reviewers approve without reading, or writers go round it, more weeks won't help. Change something first.

### Week 5: make Windows insist

1. Turn on the policy on the test computers, as in the *Administrator Guide*. For macros, Office has settings of its own ("Set up Office to insist on signatures").
2. Run the [tests below](#tests-to-pass).
3. Leave it on for a week of ordinary work.

### Week 6: the bad days, and the end

1. Do a restore and an upgrade from the guides alone.
2. Cut Brigalow off from the vault for an hour, as in SOP 9, step 1, and see what stops. Then connect it again. **Don't disable the key to try it.** That's for good, and nobody can download the files it signed after that.
3. Run the signing report again, and collect [what you keep](#what-you-keep).
4. Decide. Then keep it and [hand it over](#hand-it-over), or remove it.

## Tests to pass

Somebody who didn't install Brigalow does these. Write down what happened, and not only yes or no.

| | Do this | It passes if |
| --- | --- | --- |
| 1 | Send a script that only reads something | It's signed, or a reviewer is asked, as your setting says |
| 2 | Send a script that deletes files | A reviewer is asked, and the page shows the line |
| 3 | Try to approve a script you sent | You can't |
| 4 | Send a script that downloads code and runs it | It's blocked, and nobody can let it through |
| 5 | Run a signed script on a test computer | It runs |
| 6 | Change one character in it, and run it again | Windows refuses it |
| 7 | Run a script that was never signed, in Windows PowerShell and in PowerShell 7 if you have it. Then again with `-ExecutionPolicy Bypass` | Windows refuses it each time |
| 8 | Open an Excel file with a signed macro, and then one with an unsigned macro | The first works, and the second doesn't |
| 9 | Take somebody out of the approvers' group, and block them | They can't approve, and can't get back in |
| 10 | Find out who approved one file, and when, from the log | It takes less than five minutes |
| 11 | Look for the same entry in your SIEM | It's there |
| 12 | Restore the database to yesterday, from the guide alone | The site works, and you know what was lost |
| 13 | Upgrade to the newest version and go back, from the guide alone (SOP 14) | The site works each time, and you know what was lost by going back |
| 14 | Cut Brigalow off from the vault, then connect it again (SOP 9, step 1) | Nothing is signed meanwhile, signed files still run, and waiting files are signed afterwards |

**Keep the failed ones.** A pilot where everything passes the first time probably wasn't tried hard enough.

### What we saw in the same tests

We did most of these ourselves in December 2026 and on 1 January 2027, on test sites with made-up people. So you know what to expect, and a different result is worth asking about. **It worked for us isn't proof that it works for you.**

| Test | What we saw | What we haven't shown |
| --- | --- | --- |
| 1, 2, 4 | [One harmless, one risky and one dangerous script](../proof/clean-install/README.md#installed-from-the-guide) were signed, held and blocked | How your own scripts come out |
| 3 | [The person who sent a file couldn't approve it](../proof/trial-installation/README.md). A test checks it with every change (AT-APR-02) | |
| 5, 6 | [On Windows 11, with Group Policy,](../proof/group-policy/README.md#what-kim-saw) the signed script ran. The changed one was refused, with `HashMismatch` | Your own certificate authority |
| 7 | The same page: refused, with `NotSigned`. `-ExecutionPolicy Bypass` [didn't help](../proof/windows-lab/README.md#scripts). **PowerShell 7 [ran it](../proof/windows-11/README.md)** until it had a setting of its own. With App Control and no Group Policy, an unsigned script started that way [runs, but restricted](../proof/app-control/README.md) | App Control sent out by Group Policy or Intune. We loaded it on each computer |
| 8 | [In Excel in Microsoft 365 Apps](../proof/microsoft-365-apps/README.md#excel), signed macros ran and unsigned ones didn't | We had no licence, and counted only what ran before the sign-in window |
| 9 | [A blocked person was signed out, and couldn't return](../proof/windows-lab/README.md#in-brigalow) | Taking away only the group, by hand. A test covers it (AT-ID-08) |
| 10 | The log had [every entry, and nothing was missing](../proof/windows-lab/README.md#in-brigalow) | How long somebody new takes to find one |
| 11 | [All 431 entries reached Microsoft Sentinel](../proof/windows-lab/README.md#in-brigalow) | Splunk, syslog and others. We only tried stand-ins for them |
| 12 | [9 minutes to restore and check, and 7 to move the site](../proof/clean-install/README.md#restored-the-database-by-sop-15) | A large database |
| 13 | [Upgraded in 4 minutes](../proof/clean-install/README.md#upgraded-from-1105-to-1114-by-sop-14), and the site answered throughout. In December, [going back took 6](../proof/trial-installation/README.md) | Going back across those two versions |
| 14 | [Back 28 seconds after the connection was](../proof/operations/README.md#passwords-and-the-vault). Nothing could be signed meanwhile | An hour without it, with files waiting. A test with a stand-in covers the wait (AT-SIGN-05) |

## How you'll know

Choose your own numbers before week 1, and write them down. The *Administrator Guide* says how to read **Numbers for a period**.

| What to measure | Why | An example to change | Where the number comes from |
| --- | --- | --- | --- |
| How many of the chosen scripts were signed | Whether it can do the job | 9 out of 10 | **Signed files**, compared with your list of chosen scripts |
| How long an ordinary file waits for a decision | Whether people will put up with it | Half in less than a day, counting nights | **Numbers for a period**, "The work for reviewers" |
| How many files needed no person | How much reviewers have to read | At least a third, if your setting allows it. With `--without-review nothing` it's always none | **Numbers for a period**, "Signed by the checks alone" |
| How many were sent back, and why | Whether the reasons help the writers | Every rejection has a reason the writer understood | The same page, "Rejected by a person". Then ask the writers |
| How many were blocked | Whether the checks find anything | Somebody looked at each one | The same page, "Blocked by the checks" |
| Unsigned scripts left on the shares you chose | Whether the work is finished | None that somebody still uses | The [signing report](signing-report.md), before and after. [We tested it](../proof/signing-report/README.md) on a share with known files |
| Scripts on test computers that run without a signature | Whether it's really enforced | None, after week 5 | Tests 6 and 7, on every test computer. While App Control only watches, event 8028 in Windows' log, as in the *Administrator Guide*, "Step 3. Watch first" |
| Calls to the help desk | What it costs you | Fewer than 1 a day in week 5 | Your help desk |
| Questions the guides didn't answer | Whether you can run it yourselves | All of them sent to us | A list that everybody can add to |

**We have no numbers from real staff to compare yours with.** Nobody outside the project has used Brigalow for their work yet.

## At the end

Write two pages: what you measured, which tests failed, what you'd change, and whether you'd go on. Three honest answers are possible:

- **Go on.** Then plan the rest of your computers in groups, and arrange an [outside security test](../assurance/test-scope.md) of your own set-up first.
- **Go on later,** when something on the known limits is fixed.
- **Stop.** First follow "Take signing away again" in the *Administrator Guide*, in its order, or signed files can stop working. Then follow "Remove Brigalow" in the Azure guide.

### What you keep

Collect these before anything is removed. Most of them can't be made afterwards.

| Keep | How to get it | Who needs it |
| --- | --- | --- |
| The signing report, from before and after | [Signing report](signing-report.md) | Whoever decides, and the Windows team |
| The list of signed files, with who approved each | **Signed files**, then **Download for Excel** | Your security and records teams |
| The audit log, and its last number and hash | **Audit log**, then **Download as evidence**. Check it with `brig audit verify` ([how](../assurance/evidence-pack.md#3-add-the-audit-log-and-how-to-check-it)) | Your security team |
| The same last entry from your SIEM | Ask whoever runs it | Your security team. It shows that nobody rewrote the log |
| The assurance papers for the version you used | The [evidence pack](../assurance/evidence-pack.md), filled in | Whoever would authorise it |
| The 14 tests, with what happened, and your numbers | Your own notes | Whoever decides |
| The signed scripts, and your two public certificates | Where you put them | The Windows team. Signed files go on working without Brigalow, for as long as their certificate or timestamp lets them |

**These show what happened in your pilot.** They don't show that you comply with anything. Your assessor decides that.

### Hand it over

If you go on, somebody has to own it from the day the pilot ends. Agree on each of these, by name:

- [ ] Who runs the server, and has the private folder from the installation (*Azure Deployment Guide*, "Finish the installation")
- [ ] Two administrators, two key custodians and at least two approvers, none of them from whoever helped you
- [ ] Every account of whoever helped you is closed, in Azure, in Entra ID and in Brigalow
- [ ] Who does the daily check, and the restore practice (SOPs 10 and 15)
- [ ] Who renews the certificate, and when they start
- [ ] Who reads about new versions, and upgrades (SOP 14)
- [ ] What's still missing from the [hardening guide](../assurance/hardening.md)
- [ ] Who arranges the [outside security test](../assurance/test-scope.md), before the rest of your computers depend on it

[Who is responsible for what](../assurance/responsibilities.md) is a table to start from.

## For whoever offers a pilot

**This part talks to customers, so it waits for marketing sign-off.** Nothing in it has been agreed with anybody.

**Agree on these in writing.** Everything in brackets is for you to decide. Nothing here is an offer.

| | |
| --- | --- |
| Price | [not decided, and deliberately left out of this page] |
| Azure and the certificate | [who pays] |
| Dates | [start], [end], and the day when everything is removed if nobody says otherwise |
| Scope | The two columns under [What's in it](#whats-in-it-and-what-isnt) |
| Done means | The 14 tests were carried out and written down. It doesn't mean that all of them passed |
| Help | [name], on [days], by [a way that isn't email about a secret] |
| Access | [who does what needs an administrator's rights, and which accounts are closed at the end] |
| Data | Only scripts the customer chose, with passwords taken out first |
| Left behind | The version they have, its source and its guides. There's no licence to run out |
| Faults | [who fixes them, and by when, if at all] |
| Not promised | That you'll comply with a framework. Certification, an assessment or an approval. That Brigalow is ready for your production systems. Whether a later version has something that's missing today |

### What to say on the first call

Use your own words. This is the order that saves time.

1. "What runs on your computers today that nobody has checked?" Listen. If the answer is "nothing", they don't need this.
2. "Who would read the scripts?" If there's nobody, a pilot will fail in week 3. Say so.
3. "Where does your certificate authority live, and who can get a certificate from it?" This takes the longest.
4. Show one script from upload to refusal, as in the *Demo Playbook*. It takes 15 minutes.
5. Read them the known limits that matter: no outside security review, one server, no SAML. Ask which would stop them.
6. Agree on who decides, and on what day.

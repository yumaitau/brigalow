# Run a pilot

Try Brigalow with a few real scripts and a few real people before you decide. This is for a government agency, a council or a managed service provider that signs its own PowerShell scripts and Office macros, so that Windows can refuse the rest.

It takes about six weeks. Most of that is waiting for a certificate, and watching how people get on.

**A pilot shows whether Brigalow suits you.** It doesn't approve it for your information, and it isn't a security test. No outside company has tested Brigalow yet. Read the [known limits](../assurance/known-limits.md) before you agree to a pilot, and not after.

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

## Before you start

- [ ] Somebody has said in writing what "it worked" means. The table under [How you'll know](#how-youll-know) is a start
- [ ] Your security team has read the [assurance folder](../assurance/README.md)
- [ ] You've chosen scripts for the test: 20 to 50 that are in use, with at least five that change or delete something
- [ ] The test computers are ones you can afford to break for a day
- [ ] You know who pays for Azure, and the end date is in their calendar
- [ ] You have a way back: how to take the Windows policy off again

## The plan

### Week 1: install

1. On the first day, ask your certificate authority for its root certificate, and tell it that a request is coming ([how](signing-certificate.md)). The root has to be in place before step 4 of the setup. Without it, the tool makes a throwaway authority.
2. Install the version **before** the newest one, so that there's an upgrade to try in week 6.
3. Follow the [Azure setup guide](azure-setup.md) as far as sending the certificate request, in step 7. Write down the times, and everything you had to ask about.
4. Decide about timestamps. **Without them, signed files stop working when the certificate ends.**
5. If you'll try macros, add `--macros` in step 6. It's off otherwise.
6. Look at the two settings that new sites should think about: a [marking](../documents/source/admin-guide/01-access.md#a-protective-marking), if you use them, and [a second person](../documents/source/admin-guide/01-access.md#two-people-for-policies-and-keys), if you have enough people.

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
3. Decide. Then keep it, or remove it.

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
| 7 | Run a script that was never signed | Windows refuses it |
| 8 | Open an Excel file with a signed macro, and then one with an unsigned macro | The first works, and the second doesn't |
| 9 | Take somebody out of the approvers' group, and block them | They can't approve, and can't get back in |
| 10 | Find out who approved one file, and when, from the log | It takes less than five minutes |
| 11 | Look for the same entry in your SIEM | It's there |
| 12 | Restore the database to yesterday, from the guide alone | The site works, and you know what was lost |
| 13 | Upgrade to the newest version and go back, from the guide alone (SOP 14) | The site works each time, and you know what was lost by going back |
| 14 | Cut Brigalow off from the vault, then connect it again (SOP 9, step 1) | Nothing is signed meanwhile, signed files still run, and waiting files are signed afterwards |

**Keep the failed ones.** A pilot where everything passes the first time probably wasn't tried hard enough.

## How you'll know

Choose your own numbers before week 1. Brigalow's page **Numbers for a period** has the first five, and the *Administrator Guide* says how to read it.

| What to measure | Why | An example to change |
| --- | --- | --- |
| How many of the chosen scripts were signed | Whether it can do the job | 9 out of 10 |
| How long an ordinary file waits for a decision | Whether people will put up with it | Half in less than a day, counting nights |
| How many files needed no person | How much reviewers have to read | At least a third, if your setting allows it |
| How many were sent back, and why | Whether the reasons help the writers | Every rejection has a reason the writer understood |
| How many were blocked | Whether the checks find anything | Somebody looked at each one |
| Scripts on test computers that run without a signature | Whether it's really enforced | None, after week 5 |
| Calls to the help desk | What it costs you | Fewer than 1 a day in week 5 |
| Questions the guides didn't answer | Whether you can run it yourselves | All of them sent to us |

## At the end

Write two pages: what you measured, which tests failed, what you'd change, and whether you'd go on. Three honest answers are possible:

- **Go on.** Then plan the rest of your computers in groups, and arrange an [outside security test](../assurance/test-scope.md) of your own set-up first.
- **Go on later,** when something on the known limits is fixed.
- **Stop.** First follow "Take signing away again" in the *Administrator Guide*, in its order, or signed files can stop working. Then follow "Remove Brigalow" in the Azure guide.

## For whoever offers a pilot

**Agree on these in writing.** Everything in brackets is for you to decide. Nothing here is an offer.

| | |
| --- | --- |
| Price | [fixed or not, and how much] |
| Azure and the certificate | [who pays] |
| Dates | [start], [end], and the day when everything is removed if nobody says otherwise |
| Scope | The two columns under [What's in it](#whats-in-it-and-what-isnt) |
| Done means | The 14 tests were carried out and written down. It doesn't mean that all of them passed |
| Help | [name], on [days], by [a way that isn't email about a secret] |
| Access | [who does what needs an administrator's rights, and which accounts are closed at the end] |
| Data | Only scripts the customer chose, with passwords taken out first |
| Left behind | The version they have, its source and its guides. There's no licence to run out |
| Faults | [who fixes them, and by when, if at all] |
| Not promised | Certification or an approval. Whether a later version has something that's missing today |

### What to say on the first call

Use your own words. This is the order that saves time.

1. "What runs on your computers today that nobody has checked?" Listen. If the answer is "nothing", they don't need this.
2. "Who would read the scripts?" If there's nobody, a pilot will fail in week 3. Say so.
3. "Where does your certificate authority live, and who can get a certificate from it?" This takes the longest.
4. Show one script from upload to refusal, as in the *Demo Playbook*. It takes 15 minutes.
5. Read them the known limits that matter: no outside security test, one server, no SAML. Ask which would stop them.
6. Agree on who decides, and on what day.

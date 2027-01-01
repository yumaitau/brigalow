# Build an installation for a security test

For whoever prepares the [outside security test](test-scope.md). It makes three places to test, with test keys and made-up data. Allow a day for the first one.

**Every command here is in one of our guides already.** This page says which ones to use, in which order, and what to choose. We've followed the Azure guide from start to finish twice, [on 29 December 2026](../proof/trial-installation/README.md) and [on 1 January 2027](../proof/clean-install/README.md). **Nobody has built a test installation from this page yet,** with all of its accounts and options. Write down what didn't work, and tell us.

It isn't permission to test. Agree on the [questions at the top of the scope](test-scope.md#what-to-decide-first) first, in writing.

| | What it is | You need | Build it |
| --- | --- | --- | --- |
| **A** | A site on Azure, set up as we recommend | An Azure subscription, and its directory, with nothing real in either | Always |
| **B** | Our own test suite, on the tester's computer | Docker, Rust, Python and OpenSSL | Always. It takes minutes |
| **C** | A server with Docker | A Linux server, PostgreSQL, a sign-in service and an HSM, all for testing | Only if you'll run Brigalow that way |

## Before you start

- **Use the version you're going to run,** and don't change it during the test. It has to be new enough to have this page in it.
- **Use a subscription and a Microsoft Entra directory made for tests.** Brigalow uses the directory that the subscription belongs to. Made-up people with real permissions don't belong in your real one.
- **Nothing real goes in.** No real scripts, names, passwords or ticket numbers. No certificate that a real computer trusts.
- **Somebody pays for it** until the last step. The *Azure Deployment Guide*, section 2, says what drives the cost.

## A. A site on Azure

### 1. Install it

Follow the [Azure setup guide](../guides/azure-setup.md) from the start, with these choices:

| Step in the guide | Choose |
| --- | --- |
| Before you start | The version for the test. Keep the codes from `git rev-parse HEAD` and `release_files.py check` for the [evidence pack](evidence-pack.md) |
| 1 | A name that nobody can mistake, such as `G=rg-brigalow-review`. You can't use the same name again for 90 days after you delete it |
| 4 | **Don't copy a root certificate.** The tool then makes a throwaway authority |
| 6 | For `--allow`, your own address for now. Leave `--without-review nothing` as it is |
| 7 | The part called *Using the throwaway authority from step 4?* |
| 8 | Both policies, as they are |
| 9 | All of it, apart from deleting the private folder. Keep that until the end |

One account does all of this. It isn't one of the accounts for the testers.

### 2. Make the people

Make these accounts in the test directory, with multi-factor authentication. Use names that are clearly made up.

| Role | Accounts | How they get it |
| --- | --- | --- |
| Submitter | 2 | The group `brigalow-submitters` |
| Approver | 2 | The group `brigalow-approvers` |
| Administrator | 2 | The group `brigalow-admins` |
| Key custodian | 2 | The group `brigalow-custodians` |
| Project administrator | 2 | An administrator gives it on the **Users** page |
| Auditor | 2 | The same |
| No role at all | 1 | Nothing. They should never get in |

For the groups, use the guide's command, with the person's ID from Entra ID:

```bash
az ad group member add -g brigalow-submitters --member-id "<the person's object ID>"
```

Give nobody two roles to begin with. Testers can ask for a mixture later, such as somebody who is an approver and a key custodian.

### 3. Turn on what you'd really use

Do this after step 2, because a second person for policies and keys needs two of each. Have all of them sign in once, and check on **Users** that there are two administrators and two key custodians. Then open `$W/app-command`, and make the line read like this, with your own address and the testers' network range:

```bash
deploy --stage app --allow 203.0.113.10/32 --allow 198.51.100.0/28 --without-review nothing --second-person on --macros --programs --sentinel
```

Then run it:

```bash
source "$W/app-command"
curl "$B/healthz"
```

- Leave out `--macros` or `--programs` if you'll never use them. Each one is more to attack, and more to pay testers for.
- **Automatic signing is off with `nothing`.** It's the choice we recommend, so test it first. If you may ever let plain scripts be signed without a person, change it to `--without-review plain` half way, run the command again, and tell the testers when. Signing without a person is then the first thing to attack.
- Webhooks, email, threat lists, pipelines and timestamps each have a [guide](../../README.md#guides). Add the ones you'll use. Each needs another system made for the test.

### 4. Put something in it

Testers need files to look at, in every state. Sign in as the made-up people, and send:

| Send | You should see |
| --- | --- |
| The scripts in the *Azure Deployment Guide*, under "Checks to do before you tell anyone". One prints text, one restarts a service, and one is blocked | Two wait for a reviewer, and one is blocked, naming the line |
| About 20 short scripts from [our own test samples](../../deploy/sandbox/samples/ordinary.txt). Save each one in a file of its own, and send the folder on **Folders** | Each waits for a reviewer. Approve half, and reject a few with a reason |
| The files ending in `.xlsm`, `.docm` and `.pptm` in [these tests](../../crates/brigalow-crypto/tests/office-signed), which have harmless macros made for this project | Each waits for a reviewer |
| A small program and an installer you made yourself, not signed | Each asks where it came from, then waits for a reviewer |

Stop one signed file, and leave a few waiting.

### 5. Check it before you hand it over

1. Go through the rest of the table under "Checks to do before you tell anyone". **If one fails, fix it first.** Otherwise you pay a tester to find it.
2. Try to get in as the person with no role.
3. Download the audit log with **Download as evidence**, and run `brig audit verify brigalow-audit.jsonl`. Keep that file. It's the log before the test.
4. Open **Help**, then **About Brigalow**. The commit there has to be the one in your [evidence pack](evidence-pack.md).

### What's different from a real site

Tell the testers, so that they don't report these as findings about Brigalow:

- The certificate's authority is a throwaway one, and its key is an ordinary file in `$W` until step 9 of the guide deletes it.
- There are no timestamps, unless you added them.
- Database backups are kept for 7 days, and logs have a daily limit, as in the template. The [hardening guide](hardening.md#4-the-installation) changes both.
- Nothing limits what Brigalow connects to. The option that sends it through a firewall has never been deployed.
- No Windows computers belong to it. A test of what Windows runs needs some of its own, set up as in the *Administrator Guide*, guide 9.

## B. Our own test suite

It covers what a site on Azure doesn't have: several organisations, a PKCS #11 device, outside checks, release windows, build records, signed checkpoints and the private authority tool. [Get your first verified signature](../getting-started.md#run-the-signing-lab) says what to install and how to choose the Docker context. Then, with the same code as A:

```sh
local_context=colima     # the name of your local engine
lab_tmp=$(mktemp -d "$HOME/brigalow-lab.XXXXXXXX")
TMPDIR="$lab_tmp" scripts/e2e.sh --context "$local_context"
python3 deploy/sandbox/test_sandbox.py --context "$local_context"
```

The first takes about 16 minutes, and removes what it made. The second tries the sandbox's own container. [Operations](../operations.md) has the command for damaged files, `python3 scripts/fuzz.py`.

**It doesn't leave a site running.** Testers work by changing the tests, or adding their own. Everything in it is made up when it starts: keys, passwords, people and files. Its sign-in service hands out any identity you ask for, so never let anybody else reach it.

## C. A server with Docker

Only if you'll run Brigalow on your own servers. Follow the [production reference](../../deploy/production/README.md), with these choices:

- **An HSM for testing,** or a separate part of one, with no real key in it. Brigalow's ordinary image has no HSM in it and doesn't start without one. The software HSM in our tests isn't for a site that stays up, so we have no steps for that.
- **Two organisations,** so that testers can try to get from one to the other. With `admin` from *Migrate and bootstrap separately*, and a new ID for each:

  ```bash
  admin org-create --org "<first ID>" --name "Example Department"
  admin org-create --org "<second ID>" --name "Example Agency"
  ```

  Each needs its own entry under `authorities` in `identity.json`.
- **A certificate authority made for the test.** Put its root under `[[trust_anchors]]`.
- **A sandbox,** if uploads are part of the test. You have to run and isolate that yourself ([how it's connected](../script-portal.md#set-it-up)).

**We haven't tried this with a real HSM.** Plan time for it before the testers start.

## While they test

- Keep the version, the settings and the people the same. If something has to change, write down when, and tell the testers.
- Look at the audit log and your SIEM each day. What the testers did and nobody noticed is worth a line in the report too.
- Put what they find in the [tracker](test-scope.md#keep-track-of-what-they-find).

## Afterwards

1. Keep the audit log, downloaded again, with the report.
2. **Keep the installation until the retest,** or plan to build it again from this page with the new version.
3. Remove A as the *Azure Deployment Guide* says, under "Remove Brigalow". That's both resource groups, the app registration and the four groups:

   ```bash
   az group delete --subscription "$S" -n "$G-sandbox"
   az group delete --subscription "$S" -n "$G"
   ```

   Then delete the made-up accounts and your private folder. The vault can't be removed for good for 90 days. It has nothing real in it.
4. For C, take away the containers, the database, its copies and the keys in the HSM.

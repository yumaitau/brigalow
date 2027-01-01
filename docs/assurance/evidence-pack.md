# The evidence pack for one version

For whoever gives an outside tester or an assessor what they need to read. It's a list, and a form that says **exactly which version** the papers are about. Papers about another version prove nothing about yours.

This page can't name the version it ends up in, because Git makes that code from the files themselves. So you fill in the form, and keep it with the copies you hand over. Don't save it in this folder, or [the check of your copy](releases.md#check-your-copy) will say that a file was added.

## 1. Fill in the form

In a fresh clone of the version, run these. They only read:

```bash
git describe --tags --always
git rev-parse HEAD
python3 -I -B scripts/release_files.py check
```

The last one needs a published version from 1.110 on. Then copy this and fill it in:

```text
EVIDENCE PACK FOR BRIGALOW

Version                       (git describe --tags --always)
Commit                        (git rev-parse HEAD, all 40 letters and digits)
Code for every file           (the last line of release_files.py check)
Compared by another route     (with whom, how, and when)
Commit shown by the site      (Help, then About Brigalow. It must be the same)
Images                        (images.json, from release_files.py built)
Settings                      (the line in app-command, without your addresses)
GitHub's run of the tests     (its address, and that every job passed at this commit)
Put together by, and when
```

**If two of the commits differ, stop.** The papers, the site and the test have to be about one version.

### The version this list was written for

| | |
| --- | --- |
| Commit | `d2077fc1eca7e1a606ae824d05b6bc28507f13ae`, and then this page and the others that came with it |
| Date | 1 January 2027 |
| Version | The papers say 1.117. It wasn't published yet, so there was no list of checksums for it |

For any other version, check that each file below is still there and still says what you need.

## 2. Collect the papers

| | Evidence | Where | What it shows, and what it doesn't |
| --- | --- | --- | --- |
| 1 | The assurance folder | [Its list](README.md) | What Brigalow does, and what you have to do. We wrote it ourselves |
| 2 | Threat model | [The long one](../threat-model.md), and [Security](../documents/Brigalow-Security.pdf), sections 4 and 5 | What we thought of. Older parts describe older versions, and say so |
| 3 | Design | [Solution Design](../documents/Brigalow-Solution-Design.pdf), [architecture](../architecture.md), [every connection](connections.md), and the [decisions](../decisions) with their reasons | How it's meant to work. The code decides |
| 4 | Known limits | [Known limits](known-limits.md) | What we know is missing |
| 5 | Scope and checklist | [Scope](test-scope.md), [checklist](../security-review-checklist.md) | What to look at. It isn't a result |
| 6 | What it's built from | `docs/releases/<version>/inventory.cdx.json` and `build-record.json`, as in [checking a release](releases.md). The [notices](../../crates/brigalow-server/static/notices.txt) | Libraries, fonts and base images. Nobody has signed it |
| 7 | What's in your images | The folder from `release_files.py built`, as in [checking a release](releases.md#list-whats-in-your-images) | Debian's and Microsoft's packages on the day you built |
| 8 | Results of our tests | [Acceptance tests](../acceptance-tests.md), and GitHub's run at this commit. Save the run's log, because GitHub doesn't keep it for ever | That our own tests passed at this commit |
| 9 | What we did by hand | [Proof](../proof), and [Test Evidence](../documents/Brigalow-Test-Evidence.pdf) | **Most of it is from December 2026, on earlier versions.** Each page has its date. None of it was repeated for every version |
| 10 | Earlier reviews | [November 2026](../security-review-2026-11-12.md), and [what was done about it](../production-readiness-2026-11-12.md) | Done with AI, before uploads, Azure, macros and programs existed. **Neither is an outside review** |
| 11 | Cryptography | [Inventory](cryptography.md) | Every algorithm, and where its key is |
| 12 | Your own settings | The form above, and your sign-off table from the *Azure Deployment Guide* | The only part that's about your site |

## 3. Add the audit log, and how to check it

For a test installation, add the log from before the test. For a real one, decide with your security team first, because it has people's names in it.

1. As an auditor or administrator, open **Audit log** and choose **Download as evidence**.
2. Check it:

   ```bash
   brig audit verify brigalow-audit.jsonl
   ```

   It says how many entries it checked, and prints the number and hash of the last one.
3. Ask whoever runs your SIEM for the same entry's `EntryHash`. They should match. **Without that second copy, the check can't show that nobody rewrote the whole log.**
4. With your own HSM, add a [signed checkpoint](../operations.md#signed-audit-checkpoints):

   ```bash
   brig audit verify checkpoint-001/audit.jsonl \
     --checkpoint checkpoint-001/checkpoint.json --public-key audit-key/audit-public.der
   ```

   Hand over the public key by another route than the log. The Azure tool doesn't set checkpoints up.

The *Administrator Guide*, guide 5, says what this proves and what it doesn't.

## 4. Before you hand it over

- [ ] The form is complete, and its commits are the same
- [ ] No passwords, tokens, private keys or `$W` folder in it
- [ ] Real addresses, names and subscription IDs are out, unless the agreement covers them
- [ ] It says that no outside company has tested Brigalow
- [ ] Somebody has agreed in writing who gets it, and when they delete it

**Nothing on this page sends anything to anybody.** That's for you to do.

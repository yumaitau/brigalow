# A real GitLab server signing without a password

On 25 December 2026, pipelines on a real GitLab server (Community Edition 19.7.0) sent a script to our test site in Azure Australia East. We made the server for this test in the same region, and deleted it afterwards.

Nobody gave GitLab a password or a token for Brigalow. Each job proved which project, branch and kind of pipeline it was, and Brigalow trusted only one:

| Pipeline | What happened |
| --- | --- |
| A push to `main`, which is protected | Accepted, signed, and downloaded in 63 seconds |
| A push to another branch | Refused, with a 401 |
| A merge request from that branch | Refused, with a 401 |
| A protected tag, `v1.0` | Refused, with a 401 |

![The four pipelines in GitLab. The first signed the script. The next two pass because they check that Brigalow refuses them, and the tag fails](pipelines.png)

The last one shows as failed because it has the signing job too, and that job stopped at the 401, as it should.

![The job that signed the script](job.png)

- **The audit log says why each one was refused:** the branch, the kind of ref, how the pipeline started, and GitLab's pipeline number.

  ![The three refusals in the audit log](audit-log.png)

- **The signed file is [here](Get-DiskReport.ps1).** Its first 246 bytes are the script exactly as it was in GitLab. `brig verify` accepts the signature and the timestamp. We then changed each of those bytes in turn, and it refused all 246.
- **GitLab won't make a tag with the default branch's name.** We tried, because a tag called `main` might have been mistaken for the branch. Brigalow's automated tests cover that case.

The runner was on a Mac, on the only network the test site accepts. The jobs are in [`.gitlab-ci.yml`](gitlab-ci.yml), and the answers are in [`results.json`](results.json).

## What this doesn't cover

- gitlab.com itself, or GitLab's shared runners
- signing by fingerprint with `brig sign`, which has only been tested with a stand-in
- Azure DevOps, which we've also only tested with a stand-in

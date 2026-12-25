# Test Evidence 10 - What we tested in Azure

These were done from 23 to 26 December 2026, in Azure Australia East.

| What we did | What happened |
|----|----|
| Signed scripts and an ordinary file with an HSM key | OpenSSL, `osslsigncode` and Windows accepted them |
| Sent a fingerprint straight to the script key, skipping the checks | Refused |
| Installed Brigalow from nothing, with only our scripts | Ready in about 17 minutes. No password was typed, shown or saved |
| Tried to read the password vault from the internet, as the Azure Owner | Refused, and recorded |
| Restored the database to a new server | Ready in 8 minutes, with every audit entry |
| Had a script in the sandbox try to reach other systems | The first try could look up a name through Azure’s own DNS. We blocked that, and nothing got through after |
| Replaced the signing key, with scripts uploaded the whole time | None was refused, and the new key took over within minutes. Two of 27 were being checked when Brigalow restarted, and were never signed. We’ve fixed that since |
| Signed a script with Azure Artifact Signing | It worked. Its certificate changes about once a day, so it doesn’t suit computers that rely on `AllSigned` |
| Sent email from a shared mailbox in another tenant | It arrived, with no password stored anywhere |
| Sent two scripts from a real GitHub Actions pipeline, running on Linux | Both were signed about 75 seconds later. The one with Linux line endings got a warning. The one with the settings in the *User Guide* didn’t |
| Let a real GitHub Actions pipeline sign in with no password, using an identity that lasts five minutes | Its script was signed. The same pipeline on another branch was refused, and so was another workflow on the same branch |
| Checked what the audit log says about pipelines that were refused | It named both pipelines, what Brigalow didn’t trust and GitHub’s run numbers. An API token used after it was turned off was recorded too. All of them reached Microsoft Sentinel |
| Had a real pipeline send five fingerprints and a script from a branch Brigalow doesn’t trust | It refused all six. The audit log has one entry for them, not six |
| Ran four pipelines on a real GitLab server, made for the test, with no password | The one on the trusted branch had its script signed in 63 seconds. Another branch, a merge request and a tag were refused |
| Ran the signing report on a file share with 15 files, on Windows 11 | Every result was right. 20,000 files took under 4 minutes on the computer’s own disk, and 10 over the network |
| Let Brigalow check its signed files again by itself, for the first time | Of 304 files, one now needs a reviewer: the same script we’d found by checking them ourselves. None was harmful |
| Stopped one of two identical signed scripts | Both were blocked, and the same script was refused when we uploaded it again. The block list had the hash that `osslsigncode` works out from the signed copy |
| Checked signed files from the site with `brig verify`, without Windows | It accepted all 15: 12 scripts, an installer, a program and a workbook. It refused every script, program and installer once we’d changed its contents or added to its end |

![Four pipelines on a real GitLab server. Two of them pass because they check that Brigalow refuses them](images/gitlab-pipelines.png)

*Figure 1. Four pipelines on a real GitLab server. Two of them pass because they check that Brigalow refuses them*

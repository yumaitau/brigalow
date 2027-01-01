# Test Evidence 10 - What we tested in Azure

These were done from 23 December 2026 to 1 January 2027, in Azure Australia East.

| What we did | What happened |
|----|----|
| Installed it by the *Azure Deployment Guide*, used it as a client would, broke it and deleted it, on 29 December 2026 | A working site in 28 minutes. An upgrade, a move to a restored database, going back to an earlier version, a lost signing key and a site that isn’t on the internet all worked. `docs/proof/trial-installation` has each test, what we fixed, and what it didn’t cover |
| Installed 1.114 by the guide again, restored its database, and upgraded a 1.105 site with its data, on 1 January 2027 | 28 minutes to install, 9 to restore and check, and 4 to upgrade. The site answered all 105 checks during the upgrade. Signed files, the audit log and a waiting script were unchanged. `docs/proof/clean-install` says what it didn’t cover |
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
| Had a real Azure DevOps pipeline sign every script in a repository, with no password | Two of six were signed straight away, and a reviewer approved four. The next build sent nothing again, and published all six. After one script changed, only that one was sent. When a file was approved later, the next scheduled build collected it by itself. Another branch was refused. `docs/proof/azure-devops` has the details |
| Ran the ready-made GitHub workflow on GitHub’s own Linux and Windows computers, with a stand-in for Brigalow | It failed while a script was waiting, with a warning on the right line. After an approval, a re-run published every signed copy. `docs/proof/github-workflow` has pictures |
| Ran the signing report on a file share with 15 files, on Windows 11 | Every result was right. 20,000 files took under 4 minutes on the computer’s own disk, and 10 over the network |
| Let Brigalow check its signed files again by itself, for the first time | Of 304 files, one now needs a reviewer: the same script we’d found by checking them ourselves. None was harmful |
| Looked at when each signed file was last checked, on 27 December 2026 | All 315 had been checked again within the last 21 hours. Nothing new was found |
| Stopped one of two identical signed scripts | Both were blocked, and the same script was refused when we uploaded it again. The block list had the hash that `osslsigncode` works out from the signed copy |
| Sent three scripts from the command that Visual Studio Code uses, signed in with the Azure CLI | One signed, one waiting for a reviewer and one blocked, each with its line numbers. In Visual Studio Code on Windows, the same answers were underlined in the script. `docs/proof/vs-code` has pictures |
| Checked signed files from the site with `brig verify`, without Windows | It accepted all 15: 12 scripts, an installer, a program and a workbook. It refused every script, program and installer once we’d changed its contents or added to its end |
| Tried six scripts in a second sandbox, on Windows | Two that only read Windows details no longer needed a person. The other four still did, including one that faked having run a command. The reviewer of a script that hid `Stop-Service` in pieces would see the real command. `docs/proof/windows-sandbox` has the details |
| Turned that sandbox on for the test site, and uploaded two scripts through the website | One that lists stopped services was signed after five and a half minutes, with no person. One that restarts a service went to a reviewer, who could see the service’s name even though the script had split it in two |

![Four pipelines on a real GitLab server. Two of them pass because they check that Brigalow refuses them](images/gitlab-pipelines.png)

*Figure 1. Four pipelines on a real GitLab server. Two of them pass because they check that Brigalow refuses them*

![What a reviewer sees after an Azure DevOps build. The grey box covers our organisation’s name](images/azure-devops-waiting.png)

*Figure 2. What a reviewer sees after an Azure DevOps build. The grey box covers our organisation’s name*

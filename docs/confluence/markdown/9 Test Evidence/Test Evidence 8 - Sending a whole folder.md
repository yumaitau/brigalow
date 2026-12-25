# Test Evidence 8 - Sending a whole folder

On 25 December 2026 we sent a folder of ten sample files to our Azure test site, from Chrome on a Mac.

![The folder at the end: five signed, one waiting for a reviewer and three left out](images/folders-finished.png)

*Figure 1. The folder at the end: five signed, one waiting for a reviewer and three left out*

| What we tested | What happened |
|----|----|
| Four harmless scripts, two of them identical | All signed. The identical ones were checked once |
| A script that restarts a service | Waited for a reviewer. The person who sent it couldn’t approve it |
| A script that downloads code and runs it | Blocked |
| A signed script, a `.bat` file and an `.xls` file | Left out, each with a reason |
| Downloading the signed copies | Four files, in their own folders. `osslsigncode` accepted every signature and timestamp |
| Fixing the blocked script and sending the folder again | Only that script was sent. It was signed |
| Putting a signed copy over its original, then sending again | It stayed signed |
| Changing a script while it waited for a reviewer | The version being reviewed was kept |

We then opened the `.zip` on Windows 11, with only signed scripts allowed. All five signed scripts were `Valid` and ran, whether or not we ticked **Unblock** first.

![Every signature is valid, and a signed script runs](images/folders-zip-check-and-run.png)

*Figure 2. Every signature is valid, and a signed script runs*

## 8.1 A bigger folder

| What we tested | What happened |
|----|----|
| 120 small scripts at once | 115 were signed in 32 minutes. Azure or the timestamp service let the other five down |
| 120 more, after we’d fixed that | **All 120 were signed,** in 28 minutes |
| Restarting Brigalow while it checked 12 files | All 12 were signed. It started eight interrupted checks again by itself |
| Sending a folder from PowerShell on Windows 11, with no browser | It saved the signed copies in the same places. Windows said they were all `Valid` |

![The script on Windows. We’ve covered our address and IDs](images/folders-send-console.png)

*Figure 3. The script on Windows. We’ve covered our address and IDs*

# A whole folder on the test site

On 25 December 2026 we sent a folder of ten sample files to our test site in Azure Australia East, using Chrome on a Mac. The design is in [decision 0009](../../decisions/0009-folders.md), and [results.json](results.json) has every result.

![Brigalow counts what it can check before it sends anything](choose.png)

## What happened to each file

| File | Result | Why |
| --- | --- | --- |
| `Month end/Get-LargeFiles.ps1` | Signed | Passed every check |
| `Month end/Archive/Get-LargeFiles.ps1` | Signed | The same file as the one above, so it was checked once and signed once |
| `Month end/Get-Total.ps1` | Signed | Passed every check |
| `Month end/Format-Report.ps1` | Signed | Passed every check |
| `Print servers/Restart-Spooler.ps1` | Needs review | It restarts a service. The person who sent it couldn't approve it |
| `Print servers/Get-Update.ps1` | Blocked | It downloads code and runs it |
| `Vendor/Setup.ps1` | Already signed | It had a signature block |
| `Vendor/logon.bat` | Left out | Brigalow can't sign that kind. Only its name was sent |
| `Budget/Forecast.xls` | Left out | An old Office format. Only its name was sent |
| `Budget/notes.txt` | Ignored | Not something that runs, so it wasn't sent or listed |

The checks took about three minutes for five different scripts, two at a time.

## The signed copies

The `.zip` had the four signed files, in the same folders, and nothing else.

- `osslsigncode`, an independent checker, accepted all four signatures and their Sectigo timestamps.
- We checked `Get-Total.ps1` against its original. It was the same, with the signature added at the end.
- After we changed one letter in a signed copy, `osslsigncode` refused it.

## On Windows

Later the same day, after fixing the blocked script, we downloaded the `.zip` again with five signed scripts. We opened it on a temporary Windows 11 computer (25H2, Windows PowerShell 5.1) that trusted the certificate and allowed only signed scripts.

| What we did | What happened |
| --- | --- |
| Marked the `.zip` as downloaded, ticked **Unblock**, and chose **Extract all** | Five files, in their own folders. None was marked as coming from the internet |
| The same, without ticking **Unblock** | Five files, all marked |
| Checked and ran every script, both ways | All five were `Valid`, and all five ran |

![Tick Unblock before extracting](zip-unblock.png)

![Extracting to a new folder](zip-extract.png)

![The folders are kept](zip-folder.png)

![Every signature is valid, and a signed script runs](zip-check-and-run.png)

Windows shows when each file was signed in UTC, because a `.zip` file can't say which time zone it means. We put the download mark on the file ourselves, because the test site didn't accept connections from that computer. The computer has been deleted.

## Sending it again

We changed three files on the computer, then chose the same folder again:

| What we did | What Brigalow did |
| --- | --- |
| Fixed `Get-Update.ps1`, which had been blocked | Checked the new version and signed it. The blocked one is still on record |
| Put the signed copy of `Get-Total.ps1` over the original | Left it alone. It stayed **Signed** |
| Changed `Restart-Spooler.ps1`, which a reviewer hadn't decided on | Kept the version being reviewed, and said why |
| Left the others alone | Didn't send them again |

![The folder after sending it again: five signed, one waiting for a reviewer and three left out](finished.png)

![Why three files were left out](left-out.png)

## What the audit log says

Each file has its own entries for being uploaded, checked and downloaded, with its place in the folder.

![The audit log, with the folder, each file in it and each download](audit.png)

## What we tested another way

- **A reviewer approving a file from a folder.** That needs a second person to sign in, so it's in the [automated tests](../../acceptance-tests.md) (AT-FLD-03).
- **Being interrupted.** We ran the page's own code in Chrome against a stand-in server that was busy, failed, refused a big file and signed the person out. It waited, tried again or stopped with a reason, and then carried on with the same folder.
- **Who can see a folder, swapped files, odd file names and emails.** These are in the automated tests, against a real database (AT-FLD-01 to AT-FLD-06).

## What we haven't tested

- A folder with hundreds of files on the test site.
- Browsers other than Chrome.

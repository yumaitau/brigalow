# The signing report on Windows

On 25 December 2026, we ran [`Get-SigningReport.ps1`](../../../scripts/windows/Get-SigningReport.ps1) on a Windows 11 Enterprise 25H2 computer in Azure Australia East, against a file share. We made the computer for this test and deleted it afterwards.

The share had 15 files. Some were really signed by Brigalow, and one had been changed afterwards:

![The report running](report-console.png)

![What it found. Every result is right](report-grid.png)

The pictures are from that day. Since 1.120, **Can't be signed** is called **Brigalow can't sign it**.

It copied the seven that needed signing into a batch, in the folders they came from:

![The batch](report-batch.png)

The whole report is [`report.csv`](report.csv). We made the two workbooks marked as unsigned and older for this test. They have the right parts, but aren't real workbooks.

## How long it takes

20,000 scripts, a quarter of them signed, on a computer with 4 processors and Windows PowerShell 5.1:

| Where it looked | Time |
| --- | --- |
| Its own disk | 3 minutes 46 seconds, about 90 a second |
| The same files, through a file share | 9 minutes 58 seconds, about 30 a second |

**So run it on the file server itself if you can.** At those speeds, 100,000 files take about 20 minutes there, or about an hour over the network. We haven't tried that many.

## What we test every time

GitHub runs [108 checks](../../../scripts/windows/test_report.ps1) on Windows with every change, in Windows PowerShell 5.1 and in PowerShell 7. They make real signed files, change one, sign one with a certificate the computer doesn't trust, lock a folder, make a link that leads back to where it started, and share a folder on the network. They also check that no original is touched.

On 1 January 2027, they also proved which other kinds Windows can sign and check: `.vbs`, `.vbe`, `.js`, `.jse` and `.wsf`. It refused to sign `.bat`, `.cmd`, `.hta`, `.wsh`, `.reg` and `.py`. We didn't test whether Windows stops a changed `.vbs` or `.js` file when somebody runs it.

Using a real share showed two mistakes that local folders didn't. The first version lost the share's name in the batch folders, and in PowerShell 7 it followed links inside a share. Both are fixed, with checks.

## What this doesn't cover

- Macro files made in Office. The report looks for the parts Office uses, and the workbook that Brigalow signed is real
- Folders in OneDrive or a DFS namespace. It lists links and doesn't follow them, so you may need to add those folders yourself

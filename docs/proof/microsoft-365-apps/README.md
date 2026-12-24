# Macros in Microsoft 365 Apps on Windows 11

On 24 December 2026 we opened signed and unsigned macros in Microsoft 365 Apps, version 16.0.20625.20254 (64-bit, Monthly Enterprise Channel), on Windows 11 Enterprise 25H2. The person was an ordinary user. The computer has since been deleted. `results.json` has every result.

- **Excel works.** It ran signed macros and refused unsigned, altered and untrusted ones, the same as [Office 2024](../office-macros/README.md).
- **PowerPoint add-ins work.** We couldn't test presentations.
- **Word isn't proven yet.** One signed document worked, but we couldn't repeat it.
- **Installed add-ins need one more policy.** Without it, Excel and PowerPoint ran unsigned ones.

## We didn't have a licence

Each app showed a sign-in window that blocks everything behind it. Excel runs a workbook's macro before that window appears, and both Excel and PowerPoint load add-ins before it. We counted only what happened by then. Word usually showed the window first, so its macros had no chance to run.

## Excel

These policies were on: only macros signed by a trusted publisher, and only V3 signatures. The last column is the control. It shows that the policies made the difference, not the sign-in window.

| File | With the policies | With all macros allowed |
| --- | --- | --- |
| Signed `.xlsm`, `.xltm` and `.xlam` | Ran | Not needed |
| The same three, not signed | Didn't run | Ran |
| One file's signature on another file's code | Didn't run | Ran |
| Signed by a publisher the computer doesn't trust | Didn't run. Office's default settings offered **Enable Content** | Ran |
| Signed workbook with a form | Ran. The form showed, and its button worked | Not needed |
| Workbook signed by the Azure test site's HSM key, before we trusted its certificate | Didn't run | Not needed |
| The same workbook, once we trusted it | Ran, and its form had the right total | Not needed |

![Excel runs the macro in a workbook signed by the test site](excel-signed-by-the-site.png)

![Excel refuses a macro that was swapped after signing. The sign-in window is there because we had no licence](excel-swapped.png)

## Installed add-ins need one more policy

The macro policies cover files that people open. They didn't stop an add-in that was installed to load when the app starts, even with trusted locations turned off for PowerPoint.

| Installed add-in | Macro policies only | With **Require that application add-ins are signed by Trusted Publisher** too |
| --- | --- | --- |
| Excel, signed | Ran | Ran |
| Excel, not signed | **Ran** | Didn't run |
| PowerPoint, signed | Ran | Ran |
| PowerPoint, not signed | **Ran** | Didn't run |
| PowerPoint, swapped after signing, or publisher not trusted | Not tested | Didn't run |

![Excel runs an installed add-in that isn't signed, with the macro policies on](excel-unsigned-add-in-runs.png)

So turn that policy on for each program. We haven't tried it in Word or Office 2024.

## Hidden code

We put different compiled code in a signed workbook, as we did [in Office 2024](../office-macros/README.md#hidden-code-added-after-signing). Excel ran the signed source every time, even with all macros allowed. So the attack didn't work in this version at all, and this test can't show whether the signature check would have stopped it.

## Word

With the policies on, a signed document's macro ran the first time Word opened. After that the sign-in window always came first, even after a restart, so signed and unsigned files looked the same. A document with a swapped signature did show "Macros have been disabled".

## How we made the files

Office 2024 made the four original files, which are in [`crates/brigalow-crypto/tests/office-signed`](../../../crates/brigalow-crypto/tests/office-signed). We made the templates and add-ins by changing their type, then signed them with Brigalow's own code and a throwaway certificate. We wrote the same registry values that Group Policy writes.

## Not tested

These need a computer with a Microsoft 365 licence:

- Word, and PowerPoint presentations
- typing in a signed file and saving it, or changing its macro
- files marked as downloaded. One of our scripts pressed **Enable Editing** behind the sign-in window, which a person can't do, so we threw those results out

We also haven't tested 32-bit apps, other update channels, or policies sent by Group Policy, Intune or Microsoft's cloud service.

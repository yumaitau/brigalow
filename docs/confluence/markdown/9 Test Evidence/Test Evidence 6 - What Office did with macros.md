# Test Evidence 6 - What Office did with macros

## 6.1 In a workbook people used

The signed workbook’s macro ran and showed its form, with the right total. Its button worked. The unsigned one opened, but its macro didn’t run.

![The form in the signed workbook](images/windows-lab-excel-form.png)

*Figure 1. The form in the signed workbook*

## 6.2 In every type of file

On another computer the same day, we opened files of all eight types in Excel, Word and PowerPoint 2024. Office was set to run only macros from trusted publishers, with the newest kind of signature.

| File | Did the macro run? |
|----|----|
| Signed, all eight types | Yes, without asking |
| The same files, not signed | No |
| One file’s signature on another file’s code | No |
| Signed, then typed in and saved | Yes. It kept its signature |
| Signed, then its macro was changed | No. Office removed the signature |
| Signed by a publisher the computer doesn’t trust | No |
| Signed, and marked as downloaded | Yes, after choosing **Enable Editing**. Excel add-ins (`.xlam`) didn’t |

![Excel refuses a macro that was swapped after signing](images/office-macros-excel-swapped.png)

*Figure 2. Excel refuses a macro that was swapped after signing*

**We also tried to hide code.** Office keeps a compiled copy of each macro. We put different code in that copy after signing. Office ignored it whenever it relied on the signature. It ran only when Office was set to allow every macro, so never use that setting.

## 6.3 In Microsoft 365 Apps

Later that day, we tried Microsoft 365 Apps, 16.0.20625.20254, on Windows 11 Enterprise 25H2. **We had no licence, so a sign-in window covered each program soon after it opened.** We counted only what happened before that.

| What we opened | Result |
|----|----|
| Excel workbook, template and add-in, signed | The macros ran |
| Unsigned copies of those, a workbook with swapped code, and one from a publisher the computer doesn’t trust | The macros didn’t run. They did once we allowed all macros, so the settings made the difference |
| The workbook signed by the test site | Its macro and form worked, once the computer trusted the site’s certificate |
| Unsigned add-ins, installed in Excel and PowerPoint | **They ran,** until we set the policy that says add-ins must be signed |
| Signed add-ins, installed in Excel and PowerPoint | They ran with that policy on |
| Word documents | One signed document worked the first time. After that the sign-in window came first, so we can’t say |

![Excel in Microsoft 365 Apps runs the macro in a workbook signed by the test site](images/microsoft-365-apps-excel-signed-by-the-site.png)

*Figure 3. Excel in Microsoft 365 Apps runs the macro in a workbook signed by the test site*

Hidden code didn’t run here even with all macros allowed. So that attack doesn’t work in this version, and we can’t tell whether the signature would have stopped it.

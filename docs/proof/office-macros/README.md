# Office macro evidence

Tested on 24 December 2026 (Australian time) in real desktop Excel, Word and PowerPoint, on a temporary Windows Server 2025 machine that has since been deleted. Office was Office LTSC 2024, version 2408, build 16.0.17932.21222, 64-bit. It hadn't been activated.

Office made every file. They were signed with Brigalow's own code and a throwaway certificate, then opened the way a person would open them. Unless a row says otherwise, the policies recommended in the Administrator Guide were on: only macros signed by a trusted publisher, and only V3 signatures.

| File | Did the macro run? |
| --- | --- |
| Signed: all eight types (`.xlsm`, `.xltm`, `.xlam`, `.docm`, `.dotm`, `.pptm`, `.potm`, `.ppam`) | **Yes**, without asking |
| The same files, not signed | No |
| Signed workbook that has a form | Yes |
| Signed workbook or document, after typing in it and saving | Yes. It still has its signature |
| Signed workbook, after changing the macro and saving | No. Office warned that it would discard the signature, and did |
| One file's signature put on another file's code | No |
| Signed, and marked as downloaded from the internet | Yes, after choosing **Enable Editing** |
| Signed Excel add-in (`.xlam`), marked as downloaded | No. Microsoft documents this |
| Signed by a publisher the computer doesn't trust | No. With Office's default settings, it offered **Enable Content** |

![Excel running a macro in a file that Brigalow signed](excel-signed.png)

![Excel refusing a macro that was swapped after signing](excel-swapped.png)

![Excel warning that changing a macro discards the signature](excel-editing-macro.png)

## Hidden code added after signing

Office keeps a macro as source code and as a compiled copy. Brigalow removes the compiled copy. Someone could add a different one later, and the signature would still match, because it covers only the source. We made that attack in Excel and Word.

| Macro settings | Which code ran? |
| --- | --- |
| All the recommended policies | The signed source |
| Signed macros only, without the V3 policy | The signed source |
| Office's default settings | The signed source |
| **Control:** all macros allowed | **The hidden code** |

So Office ignored the hidden copy whenever it relied on the signature. It ran it when macros were allowed without checking. **Never set Office to allow all macros,** even for signed files.

## Agreement with Microsoft's own signing tool

Microsoft's signing package for Office signed four of the same files, one with a form. Brigalow works out the same V3 hash for all four. They're kept in [`crates/brigalow-crypto/tests/office-signed`](../../../crates/brigalow-crypto/tests/office-signed), and a test checks them in every build.

**`signtool verify` can't check these files.** It says "No signature found" when a V3 signature is on its own, even one made by Microsoft's tool. When we gave it a file with a deliberately wrong V3 signature beside two older ones, it still said the file was fine. Use Office to check, not `signtool`.

## Tested later the same day

A workbook signed by the test site's HSM key ran in Excel 2024 on another computer. Its form was shown and used. See the [Windows test](../windows-lab/README.md#the-workbook).

## Not tested

Older versions of Office, 32-bit Office, Office for Mac, and add-ins installed to load when the app starts. We [tested Microsoft 365 Apps separately](../microsoft-365-apps/README.md).

`results.json` has every result.

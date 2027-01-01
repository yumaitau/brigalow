# 0006: Signing Microsoft Office macros

Status: accepted. Built, and off unless a project turns it on. [Proven in desktop Office 2024](../proof/office-macros/README.md) on 24 December 2026. Date: 23 December 2026.

## Decision

People can upload Word, Excel and PowerPoint files with macros, the same way they upload PowerShell scripts.

1. **Only the current file formats** (`.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`, `.ppam`, `.ppsm`). Older ones such as `.doc` and `.xls` are refused, with advice to save them in a current format. `.ppsm` came after version 1.119. It's a `.pptm` that says it's a slide show: the parts, the macro project and what the signature covers are the same, and so are all the checks. It hasn't been opened in PowerPoint yet.
2. **A person approves every macro.** The sandbox runs Linux without Office, so it can't run a macro to watch it. A quiet scan never leads to a signature by itself. This may change once there's a list of harmless commands that has been tested.
3. **What's signed is what was read.** A macro project holds source code and a compiled copy, and they can differ. Office may run the compiled one. Brigalow removes the compiled copy before signing, so Office has to build it again from the source the reviewer saw.
4. **Only the newest signature type (V3).** The older two are based on MD5 or leave out parts of the project (CVE-2020-0760). A file with any earlier signature has it removed. Office needs an update from about March 2021 or later to accept V3.
5. **The same key, policies, approvals and audit log as scripts.** The signing key still refuses anything that didn't come through the portal.

## How a V3 signature is made

From Microsoft's [MS-OVBA] 2.4.2.5 to 2.4.2.7 and [MS-OSHARED] 2.3.2. The hash covers a fixed form of the project's settings, references, source code and forms. It goes in a `SpcIndirectDataContentV2` structure, inside an ordinary CMS signature, in a part called `vbaProjectSignatureV3.bin`.

Office differs from the published specification in these ways. We checked each one against files signed by Excel, Word and PowerPoint:

| Where | What Office does |
| --- | --- |
| `REFERENCEREGISTERED.Libid` | Hashes it as UTF-16, but keeps the size as the number of characters |
| The end of a module's source | Leaves out whatever follows the last line break |
| `REFERENCEORIGINAL` | Also hashes the `REFERENCECONTROL` record that follows it |
| Values in the `PROJECT` stream | Hashes them without their quotation marks |
| A form's streams | In directory order, each padded with zeros to a multiple of 1023 bytes |
| `SigFormatDescriptorV1` and `SigDataV1Serialized` | Little-endian binary structures, not DER, although the specification says DER |
| Offsets in `DigSigInfoSerialized` | Count from an 8-byte header that isn't stored in these files |

[A prototype](../../deploy/dev/office_macros) gave the same hash as Office for four files: one workbook with SHA-1 that has forms and ActiveX controls, and one workbook, one document and one presentation with SHA-256. Those files belong to other projects, so they aren't in this repository. Four of our own are, made in Office 2024 and signed with Microsoft's tool. A test checks them in every build.

Brigalow's own code, written separately in Rust, gives the same hash as Office for the three SHA-256 files, and the prototype agrees with Brigalow's version of all four.

Removing the compiled copy from those four files didn't change the source hash. So **the source hash doesn't cover the compiled copy**, and that's why Brigalow removes it. We don't know how much Office itself checks. The specification says the separate `compiledHash` field should be empty, but in files Office signed it holds 32 bytes. Brigalow leaves it empty. Someone who changes a signed file afterwards could add a compiled copy to it. Office 2024 ignored that copy whenever it relied on the signature, and ran the signed source. It ran the added copy only when set to allow all macros.

## What Brigalow does with a file

1. **Reads it strictly.** The zip, its two lists of contents and the macro project all have to make sense in exactly one way. Two parts with nearly the same name, an unexpected element or a record out of order is refused, because Office might read it differently.
2. **Refuses what a signature can't cover:** Excel 4.0 macro sheets, files with a password, and documents that already have a signature over the whole document.
3. **Shows the reviewer every module**, with the line numbers Office's editor shows. Text kept inside forms is listed too, because code can read it.
4. **Writes a new project from what it read**: the source, compressed again; the project's settings, forms and licences; and nothing else. Every line of code ends the same way, and the last line always ends, because Office leaves an unfinished last line out of the signature.
5. **Signs that**, and puts it back in the same document. The other parts keep their content.

The same file and signature always give the same bytes. A [fuzz target](../../fuzz/fuzz_targets/office.rs) damages good files and checks that anything still accepted reads the same after it's rewritten.

## What the code can do, in plain words

Added after version 1.120. The person who approves a workbook is often the one who owns it, and may not read VBA. So the page starts with a short list: what the code can do, what the rules can't tell, what they didn't recognise, and what they can't see.

- **Fixed rules make it, and never a language model.** They're in `crates/brigalow-core/src/macros/summary.rs`, and read the code with the same reader as the findings.
- **It describes and doesn't judge.** There's no score, no colour and no "safe". A test fails if the page has words like that.
- **It decides nothing.** What's blocked and what needs a person never depend on it. It isn't kept in the record either. The server works it out when somebody first opens the file's page, and keeps the lines of up to 200 files in memory, for the page and the API. Only two Office files are read at once, and others wait their turn. A deleted file has no list.
- **It needs more proof than a finding.** A finding points at a word wherever it is. "It can" needs the word to be used as a call, so a comment or a message doesn't count. Anything a finding points at that this can't confirm is under "The rules can't tell", and never under "Not recognised". A test checks that for every rule.
- **"Not recognised, but still possible" is there so that people look for those things themselves.** It comes from the table of rules, so the page can't claim to look for something that no rule looks for. If the code hides something, or uses an object that no rule knows, the page leaves the list out and says why. It would only be true of the part that can be read.
- **If the code hides what it does, that's said first.** Examples are a program's name that's worked out as it runs, code that's kept as text, and a call into Windows or another library.
- **If the file has its own macro with the name of one of VBA's commands,** such as `Kill`, the list says that it can't tell which one is used.

The API's answer about a file has the same lines in `macros`. Emails and webhooks don't.

### What the findings learnt

Comparing the two showed code that the findings missed, so version 1.121 changes them too:

- A value that starts with a dot, as it can inside `With`: `Shell .Path`.
- Code after a name in square brackets with an apostrophe in it, such as `['Data Sheet'!A1]`. The apostrophe was taken for the start of a comment.
- Programs made with `New`, such as `New Outlook.Application`, and not only with `CreateObject`.
- Other ways to start a program, open a web address, change a setting or have a macro run by itself: `DDEInitiate`, `ActivateMicrosoftApp`, a formula that asks another program, `Navigate`, `PrivateProfileString`, `OnTime`, `OnCalculate`, and a browser's own events on a sheet or form.

They only find more, and every Office file still needs a person. The first two can also block a file, because that code now goes through the same rules as any other. The others only explain. We compared the findings for about 12,800 samples in Microsoft's own documentation before and after: 38 say more, none says less, and none changed between blocked and not blocked.

**Files that were signed already:** the version of the rules is a fingerprint of their source, so it changes by itself. After the upgrade, Brigalow reads every signed Office file and program that it still keeps once more. A person has approved each macro, so a new finding that only explains asks nobody again. If the new reading shows something that Brigalow never signs, the file is stopped like any other: nobody can download it, and its page says why. Copies that people have still run.

## What we proved in Office

On 24 December 2026, in Office LTSC 2024 on Windows. [The full results](../proof/office-macros/README.md) include the controls.

- Office accepts a file with **only** a V3 signature, for all eight file types.
- It opens a file whose compiled copy has been removed, and runs the source.
- The signature stays after someone types in the file and saves it. Changing a macro removes it.
- A signed file with a form is accepted.
- Office ignores a compiled copy added after signing, unless all macros are allowed.

[Excel in Microsoft 365 Apps](../proof/microsoft-365-apps/README.md) accepts a file with only a V3 signature too, and runs one whose compiled copy has been removed. An installed add-in runs unsigned there unless Office is also told that add-ins must be signed.

Still to test: Word and PowerPoint presentations in Microsoft 365 Apps, older versions, and 32-bit Office.

## Alternatives

- **Microsoft's Office signing tools on Windows.** They're the reference, but need a Windows server holding the files and access to the key.
- **EPPlus and similar libraries.** Excel only, with commercial licences.

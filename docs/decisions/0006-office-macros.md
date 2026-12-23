# 0006: Signing Microsoft Office macros

Status: accepted, being built. Date: 23 December 2026.

## Decision

People can upload Word, Excel and PowerPoint files with macros, the same way they upload PowerShell scripts.

1. **Only the current file formats** (`.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`, `.ppam`). Older ones such as `.doc` and `.xls` are refused, with advice to save them in a current format.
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

[A prototype](../../deploy/dev/office_macros) gave the same hash as Office for four files: one workbook with SHA-1 that has forms and ActiveX controls, and one workbook, one document and one presentation with SHA-256. Those files belong to other projects, so they aren't in this repository. We need our own, signed in Office, before this is released.

Removing the compiled copy from those four files didn't change the hash, so Office's own signature would still match. It also means **a V3 signature doesn't protect the compiled copy**, which is why Brigalow has to remove it.

## Still to prove

- Office accepts a file with **only** a V3 signature. Microsoft's guidance implies it, but doesn't say so.
- Office opens a file whose compiled copy has been removed, and rebuilds it without breaking the signature.

Both need Windows with desktop Office.

## Alternatives

- **Microsoft's Office signing tools on Windows.** They're the reference, but need a Windows server holding the files and access to the key.
- **EPPlus and similar libraries.** Excel only, with commercial licences.

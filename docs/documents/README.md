# Brigalow documents

Each one comes as a PDF to read and a Word file to edit. They describe Brigalow as at 24 December 2026.

**Using Confluence, or want to read them here on GitHub?** The same words and pictures are in [`docs/confluence`](../confluence), with one Word and one Markdown file for each page.

| Document | For | PDF | Word |
| --- | --- | --- | --- |
| **How Script Signing Works.** What a signature is, what Windows does with it, and how to explain it | Everyone | [PDF](Brigalow-How-Script-Signing-Works.pdf) | [Word](Brigalow-How-Script-Signing-Works.docx) |
| **User Guide.** Get a script, Office macros, a program or an installer signed. Fix, review and use one | Authors and reviewers | [PDF](Brigalow-User-Guide.pdf) | [Word](Brigalow-User-Guide.docx) |
| **Administrator Guide.** People, policies, keys, the audit log, Sentinel, email, threat lists, Office macros, programs, and rolling out to Windows | Administrators and auditors | [PDF](Brigalow-Administrator-Guide.pdf) | [Word](Brigalow-Administrator-Guide.docx) |
| **Standard Operating Procedures.** 22 numbered procedures, including emergencies and restoring a backup | Administrators and operators | [PDF](Brigalow-Standard-Operating-Procedures.pdf) | [Word](Brigalow-Standard-Operating-Procedures.docx) |
| **Azure Deployment Guide.** Plan, install, check, harden and upgrade | Azure and identity teams | [PDF](Brigalow-Azure-Deployment-Guide.pdf) | [Word](Brigalow-Azure-Deployment-Guide.docx) |
| **Solution Design.** How it's built, and why | Architects and assessors | [PDF](Brigalow-Solution-Design.pdf) | [Word](Brigalow-Solution-Design.docx) |
| **Security.** What could go wrong, how it's controlled, and what's left | Security teams and assessors | [PDF](Brigalow-Security.pdf) | [Word](Brigalow-Security.docx) |
| **Test Evidence.** What happened on real Windows computers, in Office and in Azure, with pictures, and what hasn't been tested | Assessors and decision makers | [PDF](Brigalow-Test-Evidence.pdf) | [Word](Brigalow-Test-Evidence.docx) |
| **Demo Playbook.** A 15-minute demonstration, with what to say | Presenters | [PDF](Brigalow-Demo-Playbook.pdf) | [Word](Brigalow-Demo-Playbook.docx) |

## Change them

Don't edit the PDF or Word files here, because the next build replaces them. Change the text in [`source`](source), the titles and dates in [`documents.json`](documents.json), or the diagrams in [`build/diagrams.py`](build/diagrams.py), then run:

```bash
uv run docs/documents/build/build.py              # everything
uv run docs/documents/build/build.py user-guide   # one document
uv run docs/documents/build/confluence.py         # the Confluence pages
```

You need [uv](https://docs.astral.sh/uv/), pandoc 3, WeasyPrint, Poppler, librsvg, LibreOffice and Google Chrome. The scripts expect a Mac.

- **Install commands** in the Azure guide come from [`docs/guides/azure-setup.md`](../guides/azure-setup.md), so change them there.
- **Diagrams** are also saved as draw.io files in [`diagrams`](diagrams), for you to adapt. The next build overwrites them, so save your version under another name.
- **Screenshots** use made-up people. `build/screenshots.py` says how to retake them. The Windows pictures are real, and come from [`docs/proof`](../proof).

## Icons and fonts

The Azure and Entra icons in `build/icons` belong to Microsoft. Its terms allow them in architecture diagrams, training material and documentation, and don't allow them to be altered. This project's licence doesn't cover them. See [Azure architecture icons](https://learn.microsoft.com/azure/architecture/icons/). The font is IBM Plex, under the SIL Open Font License.

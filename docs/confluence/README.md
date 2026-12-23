# Brigalow pages for Confluence

All eight Brigalow documents, ready to import, with their screenshots and diagrams. Each Word file becomes one Confluence page, and the file's name becomes the page's title.

| Folder | For |
| --- | --- |
| `1 How Script Signing Works` | Everyone |
| `2 Solution Design` | Architects and assessors |
| `3 User Guide` | Script authors and reviewers |
| `4 Administrator Guide` | Administrators and auditors |
| `5 Standard Operating Procedures` | Administrators and operators |
| `6 Azure Deployment Guide` | Azure and identity teams |
| `7 Security` | Security teams and assessors |
| `8 Demo Playbook` | Presenters |

You don't need all of them. Most teams start with folders 3, 4 and 5.

## Import into Confluence Cloud

Do this once for each folder. Every folder is within Atlassian's limits of 30 files and 50 MB at a time.

1. In Confluence, open the space you want and choose **Create**, then a page.
2. Beside **Share**, open **More actions** (the three dots) and choose **Templates and import**.
3. Choose the **Import** tab, then **Word document (.docx)**.
4. Open one of these folders, select every file in it, and choose **Open**.
5. When it's done, choose **Finish**.

Confluence puts the pages under a new page called **Imported pages**, which only you can see. Then:

6. Rename **Imported pages** to the folder's name, such as *User Guide*.
7. Drag the pages into order if you need to. Their titles are numbered.
8. Check a few pages, publish any that are drafts, and change who can see them.

Import one file first to see how it looks in your site. Menu names can change, so if yours are different, see [Atlassian's guide](https://support.atlassian.com/confluence-cloud/docs/import-content-into-confluence-cloud/).

## Import into Confluence Data Center

Open a page, then choose **More options** (the three dots) and **Import Word Document**. It takes one file at a time. Keep **Don't split**, because each file is already one page.

## Good to know

- **Pages refer to each other by name,** such as *SOP 9* or *Azure Deployment Guide, section 12*. These aren't links, because Confluence only gives pages an address once they're imported. Searching for the name finds the page.
- **Copy long commands from [`docs/guides`](../guides),** not from Confluence, which may change quotation marks or line breaks.
- **We haven't tested these in a real Confluence site.** We followed Atlassian's published limits. We also read every file back with a separate converter, and no words, headings or pictures were missing.
- **Importing again makes new pages.** It doesn't update the old ones.

## Update these pages

Don't edit them here, because the next build replaces them. Change the text in [`docs/documents/source`](../documents/source), then run:

```bash
uv run docs/documents/build/confluence.py
```

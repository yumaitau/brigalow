# Brigalow pages for Confluence

All nine Brigalow documents, ready to import, with their screenshots and diagrams. Each page comes twice:

- **As a Word file,** in the numbered folders here. Confluence Cloud can import these by itself, so start with them.
- **As Markdown,** in [`markdown`](markdown), with its pictures beside it. Confluence Cloud can't import Markdown without an app. These are also easier to read on GitHub.

Each file becomes one Confluence page, and the file's name becomes the page's title.

| Folder | For |
| --- | --- |
| `1 How Script Signing Works` | Everyone |
| `2 Solution Design` | Architects and assessors |
| `3 User Guide` | Authors and reviewers |
| `4 Administrator Guide` | Administrators and auditors |
| `5 Standard Operating Procedures` | Administrators and operators |
| `6 Azure Deployment Guide` | Azure and identity teams |
| `7 Security` | Security teams and assessors |
| `8 Demo Playbook` | Presenters |
| `9 Test Evidence` | Assessors and decision makers |

You don't need all of them. Most teams start with folders 3, 4 and 5. For proof that it works, use folder 9.

## Import into Confluence Cloud

Do this once for each folder. Atlassian takes up to 30 files and 50 MB at a time.

`5 Standard Operating Procedures` has more than 30 files, so import it in two goes: everything up to SOP 15 first, then the rest. Drag the second part under the same page in step 7.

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

## Import the Markdown pages

Use these if your team already has a Markdown app for Confluence, or keeps its pages in Markdown.

1. Install an app that takes a `.zip` with pictures, from the Atlassian Marketplace. [Markdown Importer for Confluence Cloud](https://marketplace.atlassian.com/apps/1231894/markdown-importer-for-confluence-cloud) says it does. We haven't tried it, and your administrator may need to approve it.
2. Pick a folder in [`markdown`](markdown), such as `9 Test Evidence`, and make a `.zip` of it. Keep its `images` folder inside.
3. Import the `.zip` with the app, and check that the pictures came through.

The pages use only headings, lists, tables, code, quotes and pictures, with no HTML, so other tools should read them too.

## Import into Confluence Data Center

Open a page, then choose **More options** (the three dots) and **Import Word Document**. It takes one file at a time. Keep **Don't split**, because each file is already one page.

## Good to know

- **Pages refer to each other by name,** such as *SOP 9* or *Azure Deployment Guide, section 12*. These aren't links, because Confluence only gives pages an address once they're imported. Searching for the name finds the page.
- **Copy long commands from [`docs/guides`](../guides),** not from Confluence, which may change quotation marks or line breaks.
- **We haven't tested these in a real Confluence site.** We followed Atlassian's published limits. Every link and picture in the Markdown pages has been checked.
- **Importing again makes new pages.** It doesn't update the old ones.

## Update these pages

Don't edit them here, because the next build replaces them. Change the text in [`docs/documents/source`](../documents/source), then run:

```bash
uv run docs/documents/build/confluence.py
```

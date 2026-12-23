# Design: Brigalow

One system for every page of the web app. Change this file and `crates/brigalow-server/static/app.css` together.

## Direction

Enterprise tool, not a marketing site. People come here to upload a script, or to decide whether something gets signed. Pages are calm, dense enough to scan, and look the same everywhere.

- **Genre:** modern-minimal.
- **Every signed-in page:** sidebar, top bar, page heading, then panels. No page invents its own layout.
- **Sign-in and error pages:** one centred panel, no sidebar.

## Type

One family, IBM Plex Sans, bundled with the app so it works offline. IBM Plex Mono is only for code, hashes and IDs.

| Token | Size | Used for |
| --- | --- | --- |
| `--text-title` | 24px | Page heading and summary numbers |
| `--text-section` | 16px | Panel headings, brand |
| `--text-body` | 14px | Everything else, including buttons, fields, hints, tables and code |
| `--text-label` | 12px | Table headings, badges and phone navigation |

Weights: 400 for text, 500 for labels and links, 600 for headings. No other sizes, weights or families. A test enforces this.

## Colour

Tokens are in `app.css`, each with a light and a dark value. The anchor hue is eucalypt green (165).

- **Green** marks the main action, the current page and focus. Nothing decorative.
- **Status colours** always come with a word: green signed, amber needs review, red stopped, grey in progress.
- **Sidebar** stays dark in both modes.

## Parts

- **Panel:** one border, 8px corners, no shadow. Panels are never nested.
- **Table:** for any list with more than one fact per row. On phones each row becomes a labelled block.
- **Badge:** square-cornered tag with a word.
- **Buttons:** at most one solid button per view, or one per row where each row needs the same action. Deny is outlined red, never solid.
- **Motion:** none, apart from instant hover and focus states.

## Rules

- Approve and Deny stay on screen while a reviewer reads, in a bar at the bottom. The evidence is always on the same page, so nobody decides from a list.
- If someone can't do something, say why and who can. Never just leave the button out.
- Work waiting for this person shows as a count in the sidebar and a prompt on the overview.
- Lab mode must be impossible to miss.
- No inline styles: the content security policy blocks them.
- Nothing scrolls sideways, down to 320px wide.

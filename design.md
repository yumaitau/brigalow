# Design: Brigalow

One system for every page of the web app. Change this file and `crates/brigalow-server/static/app.css` together.

## Direction

Enterprise tool, not a marketing site. People come here to upload a file, or to decide whether something gets signed. Pages are calm, dense enough to scan, and look the same everywhere. Before adding anything, ask what someone would do differently because it's there. If nothing, leave it out.

- **Genre:** modern-minimal.
- **Every signed-in page:** sidebar, top bar, page heading, then panels. No page invents its own layout.
- **Sign-in and error pages:** the logo and one centred panel under a night sky, no sidebar. Dark in both modes.

## Type

One family, IBM Plex Sans, bundled with the app so it works offline. IBM Plex Mono is only for code, hashes and IDs.

| Token | Size | Used for |
| --- | --- | --- |
| `--text-title` | 24px | Page heading |
| `--text-section` | 16px | Panel headings |
| `--text-body` | 14px | Everything else, including buttons, fields, hints, tables and code |
| `--text-label` | 12px | Table headings, badges and phone navigation |

Weights: 400 for text, 500 for labels and links, 600 for headings. No other sizes, weights or families. A test enforces this.

## Colour

Colours come from the Brigalow banner: a midnight sky, outback orange and cyan rim light. Tokens are in `app.css`. Page colours have a light and a dark value, and greys lean towards midnight blue (hue 267).

- **Orange** marks the main action, the current page and the count of work waiting. Text on orange is midnight, because white on orange is too hard to read.
- **Blue** marks links and keyboard focus, so neither looks like an action or a status.
- **Status colours** always come with a word: green signed, gold needs review, crimson stopped, grey in progress. Gold and crimson sit well away from the brand orange.
- **Night sky** fills the sidebar and the sign-in and error pages in both modes, with a sunset glow at the bottom. It's drawn in CSS. No photographs.
- All text has a contrast of at least 4.5 to 1.

## Logo

A shield with a leaf inside, amber on the left half and deeper orange on the right, then the word Brigalow in white. It's one inline SVG, `templates/_logo.html`, and the shield alone is the browser tab icon. The word is drawn as shapes, so the page still uses one font family. The logo always sits on the night sky. Emails carry it as a picture, `static/mail-logo.png`, with the night sky behind it.

## Parts

- **Page heading:** a title and one link to the guide. No sentence saying what the page is. The page's main button goes on the right.
- **Panel:** one border, 8px corners, and no line under its heading. Panels are never nested. Only the decision bar and the box that asks for a reason have a shadow, because they sit on top of the page.
- **Table:** for any list with more than one fact per row. The name in each row is a link, and choosing anywhere on the row opens it. On phones each row becomes a labelled block.
- **Closed section:** a panel that shows only its heading until someone opens it. For forms people rarely need, and details that matter only sometimes. It starts open when it has an error in it, or when nothing works until it's filled in. Never hide a warning in one.
- **Badge:** a coloured tag, only for something that needs attention: a warning, a problem, or something new. Anything normal, such as Signed or Active, is plain text.
- **Buttons:** at most one solid button per page. Reject is outlined red, never solid.
- **Only some people can do it:** one grey line at the bottom says who can.
- **Progress:** four steps on every file's page: uploaded, checked, reviewed, signed.
- **Result:** one panel that says why, who, when and what to do next, in that order, for every way an upload can end. A signed file's time is in the steps under it instead.
- **Box:** only for asking why something is rejected. Everything else happens on the page.
- **Motion:** none, apart from instant hover and focus states.

## Rules

- Say each thing once per page.
- **Safety messages stay,** however tidy a page would look without them: what can't be undone, what still runs after a file is stopped, who can read an upload, and that "nothing found" isn't a promise. A test lists them. Add to it when you add one.
- Approve and Reject stay on screen while a reviewer reads, in a bar at the bottom. The evidence is always on the same page, so nobody decides from a list. If Brigalow can't show what a file does, as with a program, the page says so and offers a copy to test.
- A rejection always has a reason, and the person who asked sees it with the reviewer's name and the time.
- "Rejected" means a person said no. "Blocked" means the checks did. "Couldn't finish" means a fault. Never mix them up.
- Every status in a list has a few words beside it saying why.
- Times show in the reader's own time zone, and in UTC if scripts are off.
- Every page links to the guide for what people do there, and **Help** is at the top of every page. Guides use the exact words on the buttons, and explain what the page itself no longer does. A test fails if a guide names a button, link or status that doesn't exist, so change the guide with the screen.
- If someone can't do something, say why and who can. Never just leave the button out. In a list, say only who. The reason is on the page it opens.
- Try a page with real data before calling it done. What reads well once can be noise on twenty rows: leave out a project's name when there's only one, or a file's name when it's already in the row.
- Work waiting for this person shows as a count in the sidebar and a prompt on the overview.
- Lab mode must be impossible to miss.
- No inline styles: the content security policy blocks them.
- Nothing scrolls sideways, down to 320px wide.

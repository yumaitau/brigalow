# Design: Brigalow

One system for every page of the web app. Change this file and `crates/brigalow-server/static/app.css` together.

## Direction

Enterprise tool, not a marketing site. People come here to upload a file, or to decide whether something gets signed. Pages are calm, dense enough to scan, and look the same everywhere. Before adding anything, ask what someone would do differently because it's there. If nothing, leave it out.

The look follows the [unslop-dashboard](https://github.com/yasirnoori/unslop-dashboard) skill from version 1.105 on: a white page, thin lines, almost no shadows, dark text, one orange button, and colour only where it means something. Brigalow keeps its own logo, name and orange.

- **Every signed-in page:** a light sidebar, a top bar, a short heading, then sections. No page invents its own layout.
- **Sections aren't boxes.** They sit on the page under a heading, with a thin line between two of them. A box means something: a warning, a closed section, your decision.
- **Sign-in and error pages:** the logo and one centred panel, no sidebar.

## Space

Only these steps: 4, 6, 8, 12, 16, 20, 24 and 32 px. Things that belong together sit closer than things that don't: 6 inside a field, 12 between a heading and what's under it, 20 between fields, 24 around the page and on each side of the line between sections. The page title, headings, tables and filters all start on the same edge.

## Type

One family, Geist, bundled with the app so it works offline. IBM Plex Mono is only for code, hashes and IDs. The skill also uses Inter for small controls. We don't, because a second family for the same job is one more file to load and to keep.

| Token | Size | Used for |
| --- | --- | --- |
| `--text-number` | 38px | The one number a page is about |
| `--text-title` | 20px | Page heading |
| `--text-section` | 15px | Section headings |
| `--text-body` | 14px | Everything else, including buttons, fields, hints, tables and code |
| `--text-label` | 12px | Table headings, badges and small notes |

Weights: 400 for text, 500 for labels and things you can choose, 600 for headings and numbers. No other sizes, weights or families. A test enforces this. Numbers that line up use figures of the same width.

## Colour

Tokens are in `app.css`. Each has a light and a dark value.

- **Orange** marks the main action, and nothing else that's big. Text on orange is nearly black, because white on orange is too hard to read. A soft orange marks the count of work waiting.
- **Blue** marks links inside text, and keyboard focus. The name in a table row is a link too, but dark, because it's what people read first.
- **Status colours** always come with a word: green signed, amber needs review, red stopped, grey in progress. A soft fill and darker text, with no border.
- **The sidebar** has a very soft tint, so the content reads as the main surface.
- All text has a contrast of at least 4.5 to 1, and the edge of a form field at least 3 to 1. The search above a list is the exception: it has no edge, and its picture, its hint and the word **Search** show what it is.

## Logo

A shield with a leaf inside, amber on the left half and deeper orange on the right, then the word Brigalow in the colour of the text. It's one inline SVG, `templates/_logo.html`, and the shield alone is the browser tab icon. The word is drawn as shapes, so the page still uses one font family. Emails carry it as a picture, `static/mail-logo.png`, with a dark band behind it.

## Parts

- **Page heading:** a small line back to the page above, the title, and one quiet link to the guide beside it. If a page needs a sentence there, such as who sent a folder and when, it has a line of its own. Actions go on the right. At most one is solid. The others are words with a small grey picture, and no box.
- **Section:** a heading and what's under it. No border and no background. Sections are never nested.
- **Warning:** a soft fill in its status colour, with 12px corners. A dot comes before its heading, and everything else lines up with the words. On the overview, neighbours of one colour join into one block with thin lines, red before amber, so they read as one list of things to do.
- **Filters:** one row above a list. First the groups people choose most, as words, with a soft block behind the current one. Then a filled search field without a border, with its **Search** button inside it. Anything else is behind **Filter**, which says how many are in use. Each one in use is also shown under the row, with a way to remove it. Everything in the row is 36px high. It all works without JavaScript, by keyboard, and through the address.
- **Form:** the label 6px above its field and the hint 6px below. 20px between fields. Fields that belong together have the same height and width.
- **Table:** for any list with more than one fact per row, and the same everywhere: thin lines between rows, small grey headings, no outer border. The name in each row is a link, and choosing anywhere on the row opens it. Words and lines start on the edge of the page, and only the colour of the row under the pointer hangs over it. Columns of numbers are aligned on the right, with their headings. On phones each row becomes a block that starts with the name, and the other facts keep their labels.
- **Closed section:** a thin box that shows only its heading until someone opens it. For forms people rarely need, and details that matter only sometimes. It starts open when it has an error in it, or when nothing works until it's filled in. Never hide a warning in one.
- **Badge:** a soft tag, only for something that needs attention: a warning, a problem, or something new. Anything normal, such as Signed or Active, is plain text.
- **Buttons:** at most one solid button per page. Reject is red words on a soft red, never solid.
- **Only some people can do it:** one grey line at the bottom says who can.
- **Progress:** four steps on every file's page: uploaded, checked, reviewed, signed.
- **Result:** one panel that says why, who, when and what to do next, in that order, for every way an upload can end. The link to its guide is on the right, so the box is no bigger than what it says. A signed file's time is in the steps under it instead.
- **Your decision:** a bar that stays at the bottom of the screen. It and the box that asks for a reason have a shadow, because they sit on top of the page. Nothing else does.
- **Corner box:** over the page at the top right, for what somebody has to hear about without losing their place: the page is about to lock, or there's news about a file they're deciding on. It never moves anything, closes anything, or goes while the mouse is on it.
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
- A page that changes by itself never takes away what somebody is typing or deciding on. It says that there's news, and they choose when. It never counts as using the page, and a screen reader hears what changed.
- Work waiting for this person shows as a count in the sidebar and a prompt on the overview.
- Lab mode must be impossible to miss.
- No inline styles: the content security policy blocks them.
- The page never scrolls sideways, down to 320px wide. On a phone, the groups above a list scroll by themselves in one row. The menu wraps, so that every count of waiting work stays in sight.

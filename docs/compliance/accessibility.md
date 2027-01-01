# Accessibility

We aim for WCAG 2.2, level AA. **We don't claim that Brigalow meets it,** because nobody outside the project has checked, and nobody who relies on a screen reader has tried it. The [accessibility report](../assurance/accessibility.md) goes through each criterion. This page says what we checked over time, and what we fixed.

Find out what your organisation has to meet. For Australian Government agencies, the Digital Inclusion Standard [covers some systems that only staff use](https://www.digital.gov.au/policy/digital-experience/digital-inclusion-standard/dis-services-covered).

## What we've checked

On 26 December 2026 we checked all 133 of Brigalow's sample pages, from signing in to the audit log, plus the emails it sends.

| Check | How | Result |
| --- | --- | --- |
| WCAG 2.2 rules, levels A and AA | [axe-core](https://github.com/dequelabs/axe-core) 4.14.1, on screens 1,280 and 320 pixels wide | Found six kinds of problem, now fixed |
| Using only a keyboard | A script pressed Tab through every page | You can reach everything, and always see where you are |
| Contrast | Measured against the real pixels, where axe-core couldn't tell | Passes. Text sliding behind the bar at the bottom of a review page is harder to read until you scroll |
| Very narrow screens, the same as zooming in to 400% | 320 pixels wide | Nothing is cut off. Long commands scroll by themselves |
| What a screen reader is told | We read what the browser passes on for the upload and review pages | Every control has a name, and the order makes sense |
| Windows high contrast mode | Chrome's imitation of it, on six pages, light and dark | Everything can be read. You couldn't tell which menu item or filter was chosen, and now you can |
| PDF documents | Made as tagged PDF/UA files | Not checked with a separate tool |

**Version 1.105 changed how every page looks,** so on 31 December 2026 we checked again. All 204 sample pages pass the first and fourth checks. We pressed Tab through 68 of them, on a wide screen and a phone's: you can still reach everything, and always see where you are. We also looked at three pages in high contrast mode, light and dark.

**On 1 January 2027, for version 1.111,** we checked every page in dark colours too, at 200%, and with more space in the text. We measured the edges of fields, and did the three main jobs in the running product with only a keyboard.

**The checks with axe-core, and the ones for anything cut off, run on every change,** so a new problem stops the build. [`scripts/accessibility.py`](../../scripts/accessibility.py) does it, and you can run it yourself.

## What we fixed

- Commands to copy, in the help pages, could only be scrolled with a mouse.
- **Open folder**, on the Approvals page, had a different name for people who use voice control.
- **Entry 812** and links like it, in the audit log, were too small to press on a phone.
- Parts of a page that start closed, and the boxes that ask for a reason, weren't being checked. They are now. That found one link that was too close to another.
- The help desk's details weren't in a labelled part of the page.
- The two sets of page links on a long script had the same name.
- On a tablet, or a laptop zoomed in to about 160%, the last of the four steps and some table columns were cut off. That width is now checked too.
- High contrast mode hid which menu item and filter were chosen.
- **A page locked without a warning.** Somebody listening to it with a screen reader could look as if they'd left. It now warns people two minutes before.
- With more space in the text, long buttons on a phone ran off the side on four pages. They wrap now.
- Dates couldn't wrap, so on a phone, with more space in the text, the longest ones were cut off.
- On a tablet, one long heading pushed the **Lists in use** table off the side, and squeezed the names of the lists.
- The build's check ran without a scroll bar that takes its own room, as it does on Windows. It has one now.
- A long organisation's name was cut off at the top of the page. It wraps now.
- After a refused upload, people had to type the ticket number again.
- The build's check said nothing about text whose contrast it couldn't work out. That now counts as a problem.
- The edges of fields were too faint on a grey background.
- At 400% on a small screen, the box that asks for a reason was taller than the screen, and its buttons were out of reach. It scrolls now.
- At 400%, and once on a laptop, the bar at the bottom of a review page hid the link you were on.
- On a phone, a filter you moved to with the keyboard could stay off the side of the screen.
- **Copied**, on the buttons that copy a command, wasn't read out.
- In a light high contrast theme, the word Brigalow in the logo was white on white.

![The Scripts page in high contrast mode](accessibility-high-contrast.png)

## What we haven't checked

- **Real use with a screen reader, voice control or magnifier.** Automatic checks find some problems and miss others. Ask people who use these tools to try Brigalow before you rely on it.
- High contrast mode on real Windows.
- The PDFs and Word files, beyond how they're made.
- The page where you sign in with your organisation's account. That belongs to your identity provider.

# Accessibility report

How Brigalow's website does against each criterion of WCAG 2.2, levels A and AA. We wrote this ourselves, from version 1.111, on 1 January 2027.

**This isn't a claim that Brigalow meets WCAG.** Nobody outside the project has checked, and the most important test hasn't happened:

| Not checked | |
| --- | --- |
| A person using a screen reader | **Not checked.** Nobody who relies on one has tried Brigalow |
| A person using voice control or a magnifier | **Not checked** |
| High contrast mode on real Windows | **Not checked.** We looked at Chrome's imitation of it |
| The PDF and Word documents | **Not checked** with a tool made for that. The PDFs are made as tagged PDF/UA files |
| Emails, in a mail program | **Not checked.** We checked them as web pages |

Ask people who use these tools to try the three jobs below before you rely on Brigalow.

## Summary

Of 55 criteria, Brigalow supports 39 and partly supports 5. 10 don't apply, and 1 is for your identity provider. None is known to fail completely.

**Partly supported:** the edge of the search box (1.4.11), time limits (2.2.1), pages that update themselves (2.2.2), undoing an approval (3.3.4) and changes in a list (4.1.3).

## How we checked

- **Tool:** a program opens every page, on a wide screen, on a narrow one and in dark colours. It uses [axe-core](https://github.com/dequelabs/axe-core) 4.14.1. It also looks for anything cut off at 160%, 200% and 400%, and with more space in the text. Text whose contrast it can't work out counts as a problem. This runs on every change, and a problem stops it.
- **Script:** we checked this on every page with a small program, once, for this report.
- **Keyboard:** a program pressed Tab through all 207 pages, on a screen of 1,280 by 720 and one of 320 by 256. It checked about 7,800 stops: that you can see where you are, and that nothing covers it. Two pages that report an error start at the error, on purpose.
- **Measured:** we worked out the contrast from the real colours.
- **Source:** we read the code of the pages.
- **Product:** we tried it in the running product.

### Three jobs with only a keyboard

We used made-up people in the running product, on a screen 1,280 pixels wide, and at 320 by 256. That's the same as a 1,280 by 1,024 screen at 400%.

| Job | Presses of Tab | Result |
| --- | --- | --- |
| Upload a script, with a ticket number | 21 | Uploaded, and the page says that it's being checked |
| Find a script under **Approvals** and approve it | 28 | Signed, and the page says so |
| Reject another, with a reason | 30 | Rejected. Escape closes the box first, and the focus goes back to **Reject this script** |
| Find the signed script and download it | 36 | Downloaded, with its signature |

At 400% it took two to four fewer. On the first try there, the box that asks for a reason was taller than the screen, and its buttons were out of reach. That's fixed. The sign-in page was a stand-in for an identity provider, so we didn't check that step.

## 1. Can people perceive it?

| Criterion | Level | | What we found | How we know |
| --- | --- | --- | --- | --- |
| 1.1.1 Non-text content | A | Supports | Pictures that say something have words. Decorative icons are hidden from screen readers | Tool, source |
| 1.2.1 to 1.2.5 Audio and video | A, AA | Doesn't apply | The website has none | - |
| 1.3.1 Info and relationships | A | Supports | Headings, tables, lists, labels and named parts of the page are real ones | Tool |
| 1.3.2 Meaningful sequence | A | Supports | Read in the order it's written, each page makes sense | Keyboard, and what the browser passes on for the upload and review pages |
| 1.3.3 Sensory characteristics | A | Supports | Instructions name a thing by its words. One said "the red box at the top", now fixed | Source |
| 1.3.4 Orientation | AA | Supports | Works upright and sideways | Source |
| 1.3.5 Identify input purpose | AA | Doesn't apply | No field asks people about themselves | - |
| 1.4.1 Use of colour | A | Supports | Every state has a word. Links in a sentence are underlined | Tool, source |
| 1.4.2 Audio control | A | Doesn't apply | There's no sound | - |
| 1.4.3 Contrast of text | AA | Supports | At least 4.5 to 1 in light and dark colours. Text that slides behind the bar on a review page is harder to read until you scroll | Tool, measured |
| 1.4.4 Resize text | AA | Supports | Nothing is cut off at 200% | Tool |
| 1.4.5 Images of text | AA | Supports | Only logos | Source |
| 1.4.10 Reflow | AA | Supports | Nothing is cut off at 400%, or 320 pixels wide. Wide tables become lists, and source code scrolls by itself | Tool |
| 1.4.11 Contrast of everything else | AA | **Partly** | Edges of fields and the focus ring have at least 3 to 1 in both colours. Field edges were at 2.8 on a grey background, now fixed. **The search above a list has no edge you can see well.** Its magnifying glass and its words show where it is | Measured |
| 1.4.12 Text spacing | AA | Supports | Nothing is cut off or hidden with the spacing this asks for, at 320, 800 and 1,280 pixels. Buttons on four pages and a long organisation's name were, now fixed | Tool |
| 1.4.13 Content on hover or focus | AA | Supports | Nothing opens by pointing at it. A time shows UTC in the browser's own tip, which this allows | Tool, source |

## 2. Can people use it?

| Criterion | Level | | What we found | How we know |
| --- | --- | --- | --- | --- |
| 2.1.1 Keyboard | A | Supports | Every link, button and field can be reached and used | Keyboard |
| 2.1.2 No keyboard trap | A | Supports | Tab always gets out. Escape closes a box and goes back to its button | Keyboard |
| 2.1.4 Character key shortcuts | A | Doesn't apply | There are none | - |
| 2.2.1 Timing adjustable | A | **Partly** | A page that nobody uses locks after 15 minutes, or what your administrator chose. Two minutes before, it says so, and **Keep it open** or any key keeps it open. If that box had your focus, you go back to where you were. We haven't checked that with a screen reader. **Whatever you do, a session ends after an hour, without a warning.** You sign in again and come back to the same page. A reason you're typing for a rejection is kept, and other things you've typed aren't | Source, product |
| 2.2.2 Pause, stop, hide | A | **Partly** | While a file is being checked, its page looks for news every 4 seconds, and lists every 10. It stops when there's nothing left to wait for. The **SIEM** page does it all the time. You can't pause either. Nothing blinks or moves | Source |
| 2.3.1 Three flashes | A | Supports | Nothing flashes | Source |
| 2.4.1 Bypass blocks | A | Supports | **Skip to content** comes first on every page with a menu | Tool, keyboard |
| 2.4.2 Page titled | A | Supports | Every title says what the page is | Tool, script |
| 2.4.3 Focus order | A | Supports | Follows the order on the screen | Keyboard |
| 2.4.4 Link purpose | A | Supports | Links say where they go, by themselves or with the sentence or row they're in | Tool, source |
| 2.4.5 Multiple ways | AA | Supports | The menu, **Search scripts**, and links from **Overview** and **Help** | Source |
| 2.4.6 Headings and labels | AA | Supports | They say what follows | Source |
| 2.4.7 Focus visible | AA | Supports | A ring around whatever has the focus | Keyboard |
| 2.4.11 Focus not obscured | AA | Supports | The bar on a review page doesn't hide it, at 100% or 400%. At 400% it did, on many review pages, so there the bar now stays at the end of the page. A filter could stay off the side of a phone's screen, and now it doesn't | Keyboard |
| 2.5.1 Pointer gestures | A | Doesn't apply | Nothing needs more than one finger, or a path | - |
| 2.5.2 Pointer cancellation | A | Supports | Things happen when you let go, not when you press | Source |
| 2.5.3 Label in name | A | Supports | What's read out has the words that are shown | Script |
| 2.5.4 Motion actuation | A | Doesn't apply | Nothing responds to moving the device | - |
| 2.5.7 Dragging movements | AA | Supports | You can choose a file with a button, and never have to drag it | Source |
| 2.5.8 Target size | AA | Supports | At least 24 pixels, or enough space around it | Tool |

## 3. Can people understand it?

| Criterion | Level | | What we found | How we know |
| --- | --- | --- | --- | --- |
| 3.1.1 Language of page | A | Supports | Australian English | Tool |
| 3.1.2 Language of parts | AA | Supports | Brigalow's own words are all English. It doesn't mark the language of what people upload or type | Source |
| 3.2.1 On focus | A | Supports | Nothing happens just because something has the focus | Keyboard, source |
| 3.2.2 On input | A | Supports | Nothing is sent until you choose a button | Source |
| 3.2.3 Consistent navigation | AA | Supports | The menu has the same order everywhere. People see only what they may use | Script |
| 3.2.4 Consistent identification | AA | Supports | The same things have the same names | Source |
| 3.2.6 Consistent help | A | Supports | **Help** is in the same place on every page with a menu | Script |
| 3.3.1 Error identification | A | Supports | Errors say what's wrong in words, at the top of the page or beside the field | Source |
| 3.3.2 Labels or instructions | A | Supports | Every field has a label. Hints say what's expected | Tool, source |
| 3.3.3 Error suggestion | AA | Supports | Errors say what to do next | Source |
| 3.3.4 Error prevention | AA | **Partly** | Rejecting, withdrawing and stopping a file ask for a reason first, and you can cancel. **Approve acts at once.** You can change your mind only until the file is signed. After that you can stop the file, but the signature stays | Source, keyboard |
| 3.3.7 Redundant entry | A | Supports | If a file is refused, the ticket and where it came from are still filled in. They weren't, now fixed | Source |
| 3.3.8 Accessible authentication | AA | **Not checked** | People sign in on your identity provider's page, so ask whoever supplies that. Brigalow has no password or puzzle of its own | - |

## 4. Does it work with assistive technology?

| Criterion | Level | | What we found | How we know |
| --- | --- | --- | --- | --- |
| 4.1.2 Name, role, value | A | Supports | Every control has a name and says what it is | Tool, and what the browser passes on for the upload and review pages |
| 4.1.3 Status messages | AA | **Partly** | Results, errors, the warning before a lock and **Copied** are marked to be read out. A change in a list isn't, such as **Checking** turning into **Signed** | Source |

4.1.1 isn't here, because WCAG 2.2 took it out.

## More

[Accessibility](../compliance/accessibility.md) says what we fixed along the way, and how to run the check yourself. Found a problem? Tell whoever supplies Brigalow to you.

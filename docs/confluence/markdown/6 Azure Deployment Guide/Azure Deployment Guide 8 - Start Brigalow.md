# Azure Deployment Guide 8 - Start Brigalow

List every network range that may reach the site. Nobody else can connect.

``` bash
deploy --stage database --organisation "Example Department"
echo 'deploy --stage app --allow 203.0.113.10/32 --without-review nothing' > "$W/app-command"   # keep this up to date
source "$W/app-command"
curl "$B/healthz"
```

The `app` stage rebuilds all of Brigalow’s settings from the options you give it, so keep the whole command in that file. **If you leave out an option you had last time, it stops, tells you what you’d lose, and changes nothing.** To turn something off on purpose, add `--turn-off` with its name, once.

You should see `"status":"ok"`.

**A person approves every script to begin with.** That’s what `--without-review nothing` in the command does. Keep it until someone outside your team has tested Brigalow’s security. After that, your security team can choose to have the simplest scripts signed without a reviewer. Decision 0010 explains each choice.

The site takes PowerShell scripts. To take Office files with macros too, add `--macros` to the command. To take programs and installers, add `--programs`. Both can wait until everything else works.

Brigalow checks 6 files at once, which is about as fast as Azure allows. The script portal page says how to go faster.

## 8.1 Options for the app stage

| Option | What it does |
|----|----|
| `--allow <range>` | Lets a network reach the site. Repeat it for each one. With none, the site isn’t public at all |
| `--policies <auto>,<review>` | The names of the two signing policies. The default is `scripts-auto,scripts-review` |
| `--macro-policy <name>` | Another review policy, only for Office files with macros (section 10.7). Needs `--macros`. Without it, they use the one in `--policies` |
| `--program-policy <name>` | The same for programs and installers (section 10.8). Needs `--programs` |
| `--projects <file>` | Lets people upload to more projects, each with a key and policies of its own (section 12) |
| `--project-gone <name>` | Says that you mean to take a project out of that file. Use it once, then take it out. Repeat it for another one |
| `--teams <file>` | Groups that give people a role in one project only (*Administrator Guide*, guide 15) |
| `--tsa <folder>` | Turns on timestamps. Repeat it for a second service, up to four. They’re asked in that order |
| `--sentinel` | Sends the audit log to Log Analytics |
| `--sentinel-workspace <ID>` | Sends it to another workspace, such as your security team’s (section 11.8) |
| `--email-from <mailbox>` | Sends email from that mailbox. Add `--time-zone` if you aren’t on Sydney time |
| `--email-tenant <ID>`, `--email-app <ID>` | Needed only if the mailbox is in another tenant |
| `--threat-feeds <file>` | Compares uploads with threat lists |
| `--pipelines <file>` | Lets build pipelines you name sign in without a password (*Administrator Guide*, section 12) |
| `--macros` | Accepts Word, Excel and PowerPoint files with macros (section 10.7) |
| `--programs` | Accepts programs and installers: `.exe`, `.dll`, `.ocx` and `.msi` files (section 10.8) |
| `--without-review <choice>` | What can be signed with no person reading it: `nothing`, `plain` or `reports`. The command in section 8 has `nothing`, so a person reads every script to begin with. If it’s never been set, it’s `plain`. SOP 22 changes it |
| `--windows-sandbox` | Also tries scripts on Windows, when the Linux sandbox can’t fully try them or a person has to read them. SOP 23 has the steps |
| `--lock-after <1-60\|off>` | Locks an idle browser session after this many minutes, signs people out of Entra ID too, and records client network addresses in the audit log. Default is `15` on a new site (off on sites from before 1.109 until set) |
| `--second-person <on\|off>` | Requires a second administrator to confirm new policies and a second key custodian to activate a key. Default is `off` |
| `--marking <choice\|off>` | Shows a protective marking (`unofficial`, `official`, `official-sensitive`, `protected`) on pages and spreadsheets. Default is `off` |
| `--revocation-list <url>` | Checks whether your authority has revoked a signing certificate, using up to 8 HTTP or HTTPS CRL addresses. Off by default |
| `--checks-at-once <1-20>` | How many uploaded files are checked at the same time. Default is `6` |
| `--gb-a-day <1-1000>` | How much one person or build can upload in a day, in GB. Default is `5` |
| `--turn-off <options>` | Says that you mean to leave out options you had last time. Use it once, then take it out |
| `--support-name`, `--support-email`, `--support-phone`, `--support-url` | Shows people where to get help, on every page |
| `--logo <file>` | Shows your organisation’s logo on every page. A PNG or SVG file, 256 KB or less |
| `--webhook <address>` | Tells another system of yours when something happens. Store its key first, with `--stage webhook-key`. A message that doesn’t arrive is tried again for a day, so that system has to ignore repeats. `docs/guides/webhooks.md` has the steps |
| `--webhook-events <list>` | Which events it gets. The default is all of them |
| `--artifact-signing <file>` | Adds Azure Artifact Signing |

> **Danger:** Every run of the `app` stage starts from nothing, so keep the full command in the `app-command` file, change it there, and always run it from there.
>
> **If an option was there last time and isn’t now, the command stops.** It says what you’d lose, and changes nothing. If you mean to turn something off, name it once with `--turn-off`, such as `--turn-off macros`, then take that out of the file again. The tool remembers what’s on in `state.json`, in your private folder.
>
> Four options are exceptions: `--without-review`, `--lock-after`, `--second-person` and `--marking`. Each stays as it was until you choose again, so leaving one out won’t turn off a protection you turned on earlier. `--checks-at-once` returns to `6` if you leave it out.

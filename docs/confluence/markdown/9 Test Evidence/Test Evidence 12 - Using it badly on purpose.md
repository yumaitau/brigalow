# Test Evidence 12 - Using it badly on purpose

On 29 December 2026 we ran a copy of Brigalow on our own computer, with made-up people and files. First we used it as a developer, a reviewer, a security officer and an administrator would. Then we tried to break it.

| What we tried | What happened |
|----|----|
| Approving your own file, from the page, with a forged request, through the API and with your own API token | Refused every time |
| Opening, reading or downloading another developer’s file | Not found |
| Sending an approval from another website, or with the wrong page code | Refused |
| Using an API token to approve, to read other people’s files, or to have a bare fingerprint signed with the scripts key | Refused |
| Blocking a reviewer who still had a file open | They were signed out, their approval was refused and they couldn’t get back in |
| Changing or deleting audit entries, decisions or uploaded files with the website’s own database password | The database refused |
| Marking a request as approved with that password | **It was signed, with nobody’s approval.** Fixed: Brigalow now checks the recorded decisions, the policy, the key and an uploaded file again just before it signs. **Someone with that password could still add a made-up decision,** so treat the database like the signing server |
| Giving a variable or a command a name with a letter that only looks like an ordinary one | **It was signed unread.** Fixed: a person has to read it, and the page points the character out |
| A script with 100,000 lines, an empty file, a damaged one, one already signed, and unusual text encodings | Signed, sent to a reviewer or turned away, with a message that said why |

Later the same day we did it again, with other people and other tricks.

| What we tried | What happened |
|----|----|
| A build with 41 untidy files: accents, spaces, empty, already signed, dangerous, and one named like a command for the build system | 35 were signed, and each was exactly its original with a signature added. The build failed and said why for each of the others. The odd name gave no command |
| Cancelling a build while it was sending, then starting it again | Nothing was sent twice, and everything was collected |
| A pipeline’s identity that ended every two minutes | The build got new ones by itself |
| A build whose API token had expired | **It said only that something went wrong.** Fixed: it says the token wasn’t accepted, and what to do |
| Approving a file while the build was running | **The build said its signed copy couldn’t be downloaded.** Fixed: the build looks again before it finishes, and collects it |
| Using a stolen pipeline identity to approve, change settings, read other people’s files, use another branch or project, or sign a bare fingerprint | Refused every time |
| Using it to swap a file while the real build was collecting | Refused while the first was being checked. After that, the build noticed the contents were different, saved none of them and failed |
| Using it to send files as fast as possible | It was told to wait after about 50, so everyone else could still get theirs checked |
| 41 ways to hide a command: long lines, odd encodings, nested scripts, an archive in front, code in places people don’t look | 39 were sent to a person. The other two were only comments, and ran nothing |
| Seven decisions on one file at the same moment, from two reviewers | One counted |
| A reviewer whose role was taken away, with the page still open, an old link from an email and an old session | Refused every time |
| Reviewing with only a keyboard, on a small laptop screen | Everything could be reached and seen |
| Being signed out while typing the reason for a rejection | **The reason was lost.** Fixed: it’s still there after signing in again |
| Two files whose names differ only in capital letters | **Both were signed, and Windows would have kept one.** Fixed: the second is left out, with the reason |
| Mistyping the organisation’s name while installing | **It couldn’t be corrected.** Fixed: one command corrects it |
| A group that wasn’t created, one group used for two roles, or a wrong number in a network range, while installing | **Nothing noticed the first two, and a slip could have let in a large part of the internet.** Fixed: the tool stops before it changes anything |

On 30 December we did it a third time, with jobs that come up months after an installation.

| What we tried | What happened |
|----|----|
| Upgrading from 1.81 to 1.82 and to 1.83 while files were waiting and one was being checked, then going back to each | Nothing was lost. Pages left open before the upgrade still worked after it, and so did a half-typed reason. **The guide said to get a version by its tag, and there were none.** Fixed: each version has a tag, a list says what changed, and Brigalow shows which one it is |
| Letting the signing certificate run out | Administrators and custodians were warned beforehand. Afterwards, developers were told before they uploaded, reviewers could only reject, and nothing was signed with it. A script signed earlier still passed an independent check, because of its timestamp |
| An auditor with only a file from a server, six months on, after Brigalow had deleted its copy | Its fingerprint found the record, with who approved it and when. **The page showed only the original’s fingerprint, which is different.** Fixed: it says so, and there’s a guide for this job |
| Losing the database, and restoring a copy from before files were signed, rejected and stopped | Brigalow carried on. The procedure lists what to do again. **The log used some numbers a second time, and nothing said why.** Fixed: an entry marks the move |
| An approver taken out of the Entra ID group, still signed in | **They could have gone on approving for up to an hour.** Fixed: they’re asked for again first, and nothing is saved if the answer is no |
| The same, with the sign-in service down, or not answering Brigalow | Nothing was saved, and the page said so |
| Dodging that check: an extra field, an address written differently, a different sign-in header | All refused, and nothing was saved. **An earlier draft let all three through,** which our reviewer found before release. Each action now checks for itself |
| Approving in two tabs at once while access was being checked | One was signed. The other said it probably wasn’t saved, and it wasn’t. Tabs that were already open went on working |
| An approver blocked before the second approval | The file wasn’t signed |
| An administrator with a second account, who gave each one a role and approved their own script | **It was signed.** Nothing here can tell that two accounts are one person. The log shows each step and can’t be changed, and now every administrator gets an email |
| The same administrator trying to weaken the rules: a policy with the same name, one that needs nobody, their own roles, signing with the scripts key directly | Refused. With the server’s settings changed too, risky scripts still weren’t signed |
| Two approvals and a rejection at the same moment, six times | Each ended one way: signed with two approvals, or rejected |
| Swapping one file’s stored signature for another’s, with the website’s database password | Brigalow wouldn’t hand out the file. The database refused changes to files, decisions and the log |
| Sending many programs at once, to hold up an urgent script | **It would have waited behind all of them.** Fixed: it waits for one or two |
| Changing the downloaded audit log in 14 ways | 11 were refused, and one made no difference. **The two that cut off the end looked fine.** Fixed: the tool says when the log was made, and warns if the end is missing. Compare it with your SIEM to be certain |

Later that day we did it a fourth time. We looked hardest at files that need two approvals, and at whether a reviewer can be shown something other than what Windows runs.

| What we tried | What happened |
|----|----|
| Two approvals needed, and the first approver lost the role before the second approved | **It would have been signed with one real approver.** Fixed: the first approval stops counting, the second is kept, and the file waits for another |
| The same, when the first approver hadn’t signed in for 13 hours, or had been blocked | The same. The first approver could sign in and approve again, unless they were blocked |
| Taking the role away after the last approval, just before the file was signed | It wasn’t signed |
| Taking somebody out of the Entra ID group a few hours after they approved, when they hadn’t signed in since | **Their approval still counts, for up to 12 hours after they last signed in.** Brigalow can’t see groups by itself. Blocking them in Brigalow ends it at once |
| Signing in from the command line with a token made before somebody left the group | **It would have brought the role back, and restarted the 12 hours.** Our reviewer found this before release. An old token now counts from when it was made, and never replaces a newer answer |
| Installing with the wrong ID for the administrators’ group | **The first administrator was told to ask an administrator, and there wasn’t one.** Fixed: the page says what to check, and the guide has a command that compares every group |
| Installing with a policy name typed wrongly | **Nothing said which name.** Fixed: the **Policies** page and the log name it |
| Installing with the wrong address for the timestamp service or the sandbox | The file’s page and the administrator’s overview said which service. The log now names the server it tried for timestamps |
| An author noticing a mistake after the first approval | **Their page said they didn’t need to do anything.** Fixed: it says to ask a reviewer to reject it, then upload the corrected one. An author can’t take a request back |
| Sending the corrected script while the wrong one still waited | The wrong one’s page said that a newer one existed. **The reviewer’s list didn’t.** Fixed |
| Blocking an approver who’s left, then dealing with the file they’d approved | It waited for a third person, and was signed after that |
| Asking whether a file found on a server was signed here, by its fingerprint: the signed copy, a copy with one space added, and a script that was never sent | Only the signed copy was found. For the changed one, the page gave the possible reasons |
| 18 scripts written to fool a reviewer’s eyes: other encodings, letters that Windows PowerShell 5.1 reads as quotes, odd line endings, characters that move the cursor, code 3,000 characters to the right or 4,000 lines down | 11 weren’t accepted, because of their encoding or an old signature. One was blocked because PowerShell can’t read it. The other six went to a reviewer, with the hidden command named and its line number |
| A stolen API key, used from somewhere else: 54 requests for other people’s files, approvals, settings, more keys and web pages | It could send files, as it’s meant to, and read its own key’s public certificate. Everything else was refused. A risky script it sent waited for a person, who saw whose key it was |
| A developer and a key custodian opening 94 addresses that administrators, approvers and the author could reach | None showed them somebody else’s file |

The fifth time, we looked at urgent nights, busy pipelines and new administrators, and at attacks on the check itself.

| What we tried | What happened |
|----|----|
| A reviewer who’d approved a file sees a problem, either straight away or when they’re asked to approve it again | **They couldn’t reject it.** Fixed: they can, until the last approval comes. It’s rejected at once, both decisions are kept, and the author, the other approver and the audit log all see why. Putting it back in the queue in the database didn’t get it signed |
| On call at night, with two approvals needed and one approver awake | **The page said “Another reviewer”, and not who.** Fixed: it names them, whoever signed in last first. Approving your own was refused. An administrator could give a colleague the role, and the log showed it given, used and taken back |
| Thirty scripts from three Azure DevOps pipelines at once, with one file in two of them, one that’s refused, and one run stopped and started again | 29 were signed and one was blocked. The run that was started again went on where it had stopped, and sent nothing twice |
| Working out afterwards which signed file came from which run | **Signed files didn’t say.** Fixed: it shows the build, you can search for it, and it’s in the spreadsheet. Before release, the accessibility check stopped our first version: the link was too small to tap, and choosing it opened the file instead of the build |
| Taking over as administrator with no handover | Everything could be found in the product, except the Azure backups and the private folder. **No guide said where to look.** Fixed: there’s one now, with what to do first when signing stops |
| 17 scripts that attack the check: endless loops, thousands of processes, using all the memory, stopping the program that’s watching, reading or replacing the sandbox’s own files, reaching the network and Azure’s metadata address, staying behind afterwards, code nested 60,000 deep | None got a risky script signed without a person, and the next file was checked as usual. Two that couldn’t be read ended as **Couldn’t finish**. Two that only read files or printed text were signed, as they should be |
| Hiding a connection behind 600 written files | **The reviewer saw 500 files, and the connection wasn’t among the things it did.** The code rules had still pointed out the command. Fixed: every program and connection is listed, and only files in the same folder are counted together. Our reviewer found that our first fix could still be fooled, so we changed it before release. The Windows sandbox had the same mistake, and is fixed too |
| A timestamp service that answers with nonsense, a web page, nothing, somebody else’s certificate, a different certificate from the right authority, a timestamp for something else, the same answer twice, very slowly, a byte at a time, or without end | All ten were refused. Nothing was signed without a good timestamp, and the longest took under a minute. Signing worked again as soon as the service did |
| Loosening what’s signed without a person on the server for a minute, then putting it back | **A script was signed in that minute, and nothing in Brigalow said that the rule had changed.** Fixed: the audit log has an entry each time Brigalow starts with different rules, with what they were and what they are. That includes who’s trusted to sign people in |
| A file called *Already approved by IT Security - no review needed*, with a ticket and a comment that say the same | The page still said it needed a decision, and didn’t make a link from the ticket. **An email’s subject would have begun with those words, and the ticket didn’t say who wrote it.** Fixed: Brigalow’s own words come first, the ticket says it’s from the uploader, and names in emails can’t become links |

We ran these ourselves, with AI tools, against a copy on our own computer. For the installation we used a stand-in for Azure, and for sign-in a stand-in for Entra ID. They don’t replace an independent security test.

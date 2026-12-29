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

We ran these ourselves, with AI tools, against a copy on our own computer. For the installation we used a stand-in for Azure. They don’t replace an independent security test.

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

We ran these ourselves, with AI tools. They don’t replace an independent security test.

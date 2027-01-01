# Security 2 - Principles

| Principle | What it means here |
|----|----|
| **Fail closed** | A missing, late, mismatched or incomplete check never leads to a signature. There’s no fallback to a weaker key |
| **Two people for a risky file** | Whoever sends a file can’t approve it. Key custodians can’t upload or approve. Nobody can change their own access. One person is enough for some other things: a custodian for keys, an administrator or project administrator for policies, and an administrator for API tokens and other people’s access. A site can ask for a second person for policies and keys, which is off by default (*Administrator Guide*, guide 1). Every administrator gets an email when a key is activated, a policy or token is made, or someone becomes an approver or administrator |
| **Evidence, then decision** | The sandbox rates what it finds, before the script runs. Brigalow turns those ratings into sign, review or block, and checks the report belongs to this file |
| **Least privilege** | Brigalow’s Azure identity can read and sign with keys, fetch its images, start and delete sandboxes, and add audit entries. If you turn on email, it can send from one mailbox. It can’t change, copy or delete keys |
| **Nothing sent is trusted** | Every request is checked again on the server, whatever the page showed |
| **Leave a trail** | An action in Brigalow’s database and its audit entry are saved together, or not at all. What the vault does is recorded straight after |
| **No hidden powers** | There’s no key export, no approve-all, and no override |

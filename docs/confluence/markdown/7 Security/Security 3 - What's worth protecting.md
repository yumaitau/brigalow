# Security 3 - What's worth protecting

| Asset | Why it matters | Where it is |
|----|----|----|
| Signing key | Whoever can use it can sign as your organisation | Key Vault HSM |
| The right to ask for a signature | Accounts, approvals and policies are ways to use the key | Entra ID and the database |
| Audit log | You need it to work out what happened | Database, and your SIEM |
| Uploaded files | They can reveal server names and how you work. An Office file can contain anything that was in the document | Database |
| Certificates your computers trust | Whoever adds one can have their own files trusted | Group Policy or Intune |

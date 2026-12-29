# Test Evidence 14 - What we haven't tested

| Not tested | What to do |
|----|----|
| **Security, by an outside company** | Arrange a test of your own set-up before you rely on it |
| In Microsoft 365 Apps: Word, PowerPoint presentations, downloaded files, and saving or changing a signed file | Follow SOP 19 on a computer with a licence |
| 32-bit Office, and versions before 2024 | Follow SOP 19 with your version |
| App Control sent out by Group Policy or Intune | Test it on a few computers in audit mode first |
| App Control with your own rules | Ours was Microsoft’s example. A real policy needs its own design |
| Programs and installers from other makers, on Windows | We wrote ours for the test. `osslsigncode` also checked signatures we put on the real 7-Zip ones |
| Azure DevOps Server, and Azure DevOps with agents on Windows or Linux | Start with one harmless script |
| gitlab.com, and build systems other than GitHub, GitLab and Azure DevOps | With a token, the commands are the same. Test a short-lived identity with yours first |
| Real use with a screen reader, voice control or magnifier | Ask people who use them to try it first |
| Browsers other than Edge | Try yours. The warnings will differ |
| Installing on a subscription that has never used Azure’s container service | The tool turns it on. If every script says **Couldn’t finish**, see *When something goes wrong* in the *Azure Deployment Guide* |
| Heavy use by many people | One person sent 120 files at once. Try your own busiest day |

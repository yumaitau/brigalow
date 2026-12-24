# Test Evidence 12 - What we haven't tested

| Not tested | What to do |
|----|----|
| **Security, by an outside company** | Arrange a test of your own set-up before you rely on it |
| In Microsoft 365 Apps: Word, PowerPoint presentations, downloaded files, and saving or changing a signed file | Follow SOP 19 on a computer with a licence |
| 32-bit Office, and versions before 2024 | Follow SOP 19 with your version |
| App Control sent out by Group Policy or Intune | Test it on a few computers in audit mode first |
| App Control with your own rules | Ours was Microsoft’s example. A real policy needs its own design |
| Programs and installers from other makers, on Windows | We wrote ours for the test. `osslsigncode` also checked signatures we put on the real 7-Zip ones |
| Build systems other than GitHub Actions | The commands are the same. Try them in yours |
| Sending files from a pipeline with a short-lived identity instead of an API token | Use a token, or test it with your build system first |
| Browsers other than Edge | Try yours. The warnings will differ |
| Heavy use | One person made ten uploads. Try your own busiest day |

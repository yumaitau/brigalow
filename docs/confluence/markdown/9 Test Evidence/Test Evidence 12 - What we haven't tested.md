# Test Evidence 12 - What we haven't tested

| Not tested | What to do |
|----|----|
| **Security, by an outside company** | Arrange a test of your own set-up before you rely on it |
| Microsoft 365 Apps, 32-bit Office, versions before 2024, and Office on Windows 11 | Follow SOP 19 with your version |
| App Control sent out by Group Policy or Intune | Test it on a few computers in audit mode first |
| App Control with your own rules | Ours was Microsoft’s example. A real policy needs its own design |
| Programs and installers from other makers, on Windows | We wrote ours for the test. `osslsigncode` also checked signatures we put on the real 7-Zip ones |
| Heavy use | One person made ten uploads. Try your own busiest day |

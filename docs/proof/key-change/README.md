# Changing the signing key without stopping

On 25 December 2026, we followed SOP 8 on a separate copy of Brigalow in Azure Australia East. The whole way through, a script was uploaded about every 45 seconds. We made the copy for this test, with its own vault and database, and deleted it afterwards.

A throwaway certificate authority signed both certificates in seconds. A real one takes days or weeks, but the old key signs everything until you switch.

## What happened

| When | What we did | Which key signed new uploads |
| --- | --- | --- |
| 0 minutes | Started uploading | The old one |
| 2 to 4 minutes | Made the new key in the vault with `--stage new-key`, and connected it | The old one |
| 4 minutes | Added the new key on the **Keys** page, made a certificate request, imported the certificate and activated the key | The old one |
| 6 minutes | Created two policies with the new key, then switched to them | The new one from 8 minutes |
| 14 to 18 minutes | Disconnected the old key with `--stage finish-key` | The new one |

![Both keys, with their certificates' time left](keys.png)

![The two new policies are in use, and the two old ones aren't](policies.png)

- **25 of 27 scripts were signed,** 10 by the old key and 15 by the new one. [`results.json`](results.json) has each one.
- **No upload was refused.** From upload to signature took between 42 and 102 seconds.
- **The other two were being checked when Brigalow restarted,** once when the new key was connected and once when the old one was disconnected. They stayed at **Checking** and were never signed. Brigalow now starts checks like these again by itself, so this can't happen any more (AT-SCR-15).
- **A script signed with the old key still downloaded, exactly the same,** after the old key was disconnected.
- **A script that was waiting for a reviewer was still waiting** after the switch.

The first attempt was cut off while it was making the new key, when our own computer's session ended. Running `new-key` again carried on with the same key.

## What this doesn't cover

- A real certificate authority, or sending the new certificate to Windows computers. [The Group Policy test](../group-policy/README.md) covers sending certificates out.
- Going back to the old key after switching.
- A reviewer approving the waiting script, which needs a second person.

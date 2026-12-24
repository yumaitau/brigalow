# Solution Design 10 - The audit log

![The audit log and its copies](images/audit-chain.png)

*Figure 1. The audit log and its copies*

| Part of an entry | Meaning |
|----|----|
| `seq` | Its number, starting at 1 with no gaps |
| `at` | When, in UTC |
| `actor` | Who, by permanent ID |
| `action` | What they did, such as `script.uploaded` |
| `subject` | What they did it to |
| `details` | More about it, such as where a program came from. Never a file’s contents |
| `prev_hash`, `entry_hash` | The link to the entry before, and this entry’s own fingerprint |

**What the chain proves.** Changing, moving or removing an entry breaks every link after it. Anyone can check that with `brig audit verify`, without trusting the server.

**What it doesn’t prove.** Someone with full control of the database could remove the newest entries, or rebuild the whole chain. A second copy shows that: your SIEM’s, or a signed checkpoint. Checkpoints need an HSM connected through PKCS#11, so on Azure Key Vault, use the SIEM.

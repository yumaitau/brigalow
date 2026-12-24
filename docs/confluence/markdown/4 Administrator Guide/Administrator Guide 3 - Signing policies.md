# Administrator Guide 3 - Signing policies

A policy is a rule for one kind of signing: which key to use, who may ask, who has to approve, and whether a timestamp is needed. The script portal uses two.

| Policy | Used for | Approval |
|----|----|----|
| **Automatic** | Scripts that pass every check | None |
| **Review** | Scripts the checks send to a person, and every Office file, program and installer that isn’t blocked | One or more approvers |

## 3.1 What you can set

| Setting | Choices | Our advice |
|----|----|----|
| `approvers` | `role:approver` for anyone with the Approver role. Or named people, by their permanent ID, who also need the Approver role | `role:approver`, so you manage reviewers on the **Users** page |
| `required` | How many must approve, up to 32 | 1 to start. Use 2 if what you sign reaches important systems. The same number applies to scripts, Office files and programs |
| `ttl_seconds` | How long a request stays open, up to 7 days | 7 days (`604800`) |
| `timestamp` | `disabled`, `optional` or `required` | `required`, once you’ve set up a timestamp service |

One rejection always stops a request, whatever `required` says.

## 3.2 Policies can’t be edited

This is deliberate. Each signature records the policy that allowed it, so changing a policy would change history. To change a rule, create a new policy with a new name, then tell Brigalow to use it. SOP 7 in the *Standard Operating Procedures* has the steps.

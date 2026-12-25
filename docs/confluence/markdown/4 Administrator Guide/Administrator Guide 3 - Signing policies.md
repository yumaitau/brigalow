# Administrator Guide 3 - Signing policies

A policy is a rule for one kind of signing: which key to use, who may ask, who has to approve, and whether a timestamp is needed. The script portal uses two.

| Policy | Used for | Approval |
|----|----|----|
| **Automatic** | Scripts that pass every check | None |
| **Review** | Scripts the checks send to a person, and every Office file, program and installer that isn’t blocked | One or more approvers |

![The Policies page](images/policies.png)

*Figure 1. The Policies page*

## 3.1 Create a policy

1.  Open **Policies** and go to **Create a policy**.
2.  Give it a name. Adding the month helps, such as `scripts-review-2027-02`.
3.  Choose the key. A key made for uploaded files gives you a policy for uploaded files.
4.  Choose the rest, using the table below.
5.  Check everything, because you can’t change it later. Then choose **Create policy**.
6.  For uploaded files, ask whoever runs the server to switch to the new policy. SOP 7 in the *Standard Operating Procedures* has the steps. Nothing changes until they do.

| Setting | Our advice |
|----|----|
| **Timestamp** | Required, once you’ve set up a timestamp service. Without one, signatures stop working when the certificate ends |
| **Who approves requests** | Anyone with the Approver role, so you manage reviewers on the **Users** page. If you name people instead, they need the Approver role too |
| **How many must approve** | 1 to start. Use 2 if what you sign reaches important systems. The same number applies to scripts, Office files and programs |
| **Hours they have to decide** | 168, which is a week and the longest allowed |
| **Only these pipelines** | Leave it empty for uploaded files. Section 12 covers pipelines |

One rejection always stops a request, however many people must approve.

## 3.2 Policies can’t be edited

This is deliberate. Each signature records the policy that allowed it, so changing a policy would change history. To change a rule, create a new policy with a new name and switch to it.

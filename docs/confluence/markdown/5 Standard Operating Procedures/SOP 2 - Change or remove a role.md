# SOP 2 - Change or remove a role

| Procedure |                                                               |
|-----------|---------------------------------------------------------------|
| Purpose   | Keep people’s access matched to their job                     |
| Who       | Administrator, plus whoever manages Entra ID groups           |
| When      | Someone changes job, or a review finds access they don’t need |
| Time      | 5 minutes                                                     |

1.  Open **Users** and choose their name.

2.  For a role with a **tick box**, tick or untick it and choose **Save access**. The types of file they can upload are on the same page.

3.  For a role with a **padlock**, choose the link to its group, change the members there, then come back and choose **Only sign them out**. Even if you forget that, they can’t approve anything once Microsoft has noticed the change, but they could go on reading for up to an hour.

    ![A role from a group has a padlock. A role given in Brigalow has a tick box](images/user.png)

    *Figure 1. A role from a group has a padlock. A role given in Brigalow has a tick box*

4.  Ask them to sign in again.

5.  Open their page once more. If a role you took out of a group now has a tick box, it was given in Brigalow as well. Untick it and save.

6.  **Before you take away somebody’s Administrator role,** look at whether their page says that API tokens they made still work. Those stop with the role, and so does every build that uses one. Find out what uses each: ask them, or choose **See what it did** beside it on **Users**. If one is still needed, make a new one from your own account and put it in place first. If you only took them out of the group in Entra ID, their tokens go on working until Brigalow hears about it, so turn off any that are left (*Administrator Guide*, “Turn a token off”).

7.  **If they should never have had the role,** check what they did with it. On their page, choose **See their signed files**. It lists files they sent and files they approved, and **Approved by** says which is which. Have another approver read each one they approved, and stop any that isn’t fine (SOP 4). If they were an administrator, choose **See their activity** too, and look at **Sign-ins and access** and **Keys and settings**.

**Check it worked.** Their page shows only the roles they should have.

**Record.** The ticket number.

> **Note:** You can’t change your own access. Ask another administrator.

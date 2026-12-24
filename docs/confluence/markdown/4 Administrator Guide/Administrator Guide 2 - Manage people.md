# Administrator Guide 2 - Manage people

![Giving someone access](images/guide-people.png)

*Figure 1. Giving someone access*

![The Users page](images/users.png)

*Figure 2. The Users page*

## 2.1 Let someone new in

1.  Send them Brigalow’s address and ask them to sign in once. They’ll see a page saying they don’t have access yet.
2.  Open **Users**. They’re under **Waiting for access**.
3.  Choose **Give access** beside their name.
4.  Tick the roles they need.
5.  If they’re a submitter, untick any type of file they shouldn’t upload. All are ticked to start with, including Office files and programs if you’ve turned those on.
6.  Choose **Save access**, then ask them to sign in again.

If you use groups, add them to the right group before they first sign in and they won’t need any of this.

## 2.2 Change someone’s roles

![One person’s access. Roles from groups have a padlock, and roles given here have a tick box](images/user.png)

*Figure 3. One person’s access. Roles from groups have a padlock, and roles given here have a tick box*

1.  Open **Users** and choose their name.
2.  Look at which kind of role it is:
    - **A tick box** means it was given in Brigalow. Tick or untick it, then choose **Save access**.
    - **A padlock** means it comes from a group. Choose the link to the group, choose **Members**, and add or remove them there. Then come back and choose **Only sign them out**.
3.  They’re signed out, and the change applies when they sign in again.

> **Note:** After taking away a group role, check their page once they’ve signed in again. If the role now has a tick box, it was given in Brigalow too. Untick it and save.

## 2.3 Block someone

![A blocked person](images/user-blocked.png)

*Figure 4. A blocked person*

1.  Open their page.
2.  Under **Remove or pause access**, choose the red **Block** button.

They’re signed out straight away and can’t get back in, even if a group still gives them a role. API tokens they made stop working. What they did stays in the audit log.

To let them back in, choose **Unblock**. Tokens they made before stay off, so they’ll need new ones.

## 2.4 Why you can’t change your own page

![An administrator’s own page](images/user-yourself.png)

*Figure 5. An administrator’s own page*

This stops an administrator giving themselves more power, or locking themselves out by mistake. Ask another administrator.

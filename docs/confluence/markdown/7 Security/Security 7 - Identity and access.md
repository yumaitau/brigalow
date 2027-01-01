# Security 7 - Identity and access

![Signing in](images/signin.png)

*Figure 1. Signing in*

- **Sign-in** uses OpenID Connect with PKCE through your identity provider. Brigalow never sees a password.
- **Each answer is checked:** its signature, who issued it, who it’s for, when it expires, and that this browser asked for it.
- **People are identified by their permanent ID,** not their name or email address, which can change or be reused. A change is in the audit log. Emails go only to whoever signed in with an address last, so somebody who gets a leaver’s address doesn’t get the leaver’s mail.
- **Sessions** last an hour at most. The token is stored only as a hash, and that record is deleted 30 days after the session ends. The audit log still says who signed in.
- **Changing or blocking someone** ends their sessions at the same moment.
- **Somebody can have a role in one project only.** The database itself leaves out every other project’s files for them, so a page that forgot to check would show nothing. Whatever isn’t theirs gives the same answer as something that never existed. A role for the whole organisation is wider and wins, so an administrator has to take it away. **Users** lists everybody who still sees everything and has signed in. Beside them are the groups that give such a role, because everybody else in one sees the same from their first sign-in, and Brigalow can’t know who that is. Somebody who leaves such a group keeps what it gave until their session ends, within an hour, unless an administrator signs them out.
- **Before a decision, or anything that gives someone more,** the identity provider is asked again if it hasn’t answered in the last five minutes. The action itself refuses without that answer, however the request is written. The API’s routes for keys, policies and API tokens are the exception, because the installation needs them.
- **Multi-factor authentication** is up to Entra ID. Require it there.

The full table of roles is in the *Administrator Guide*, guide 1.

## 7.1 Command-line sign-in

This is off unless you turn it on. It lets someone already signed in to the Azure CLI use Brigalow with the same roles. Anyone who controls that person’s unlocked computer could do the same.

The installation needs it, to make the first policies before anyone has a role. After that, keys, policies and people all have pages of their own. A decision made this way needs a sign-in from the last five minutes.

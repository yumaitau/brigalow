# Azure Deployment Guide 15 - When something goes wrong

| What you see | What to do |
|----|----|
| “Nobody is an administrator here yet”, or `403` in section 9 | Run the commands under this table. They compare the groups in Entra ID with the ones Brigalow was given, and say whether you’re in them |
| “Files for this project can’t be signed yet”, or “Brigalow can’t find the signing policy that uploads need” | Open **Policies**. It names the policy that’s missing. Either it was never created (section 9), or its name is different from the one in `--policies`. Names have to match exactly, including capitals |
| **Waiting to sign**, or “The timestamp service isn’t available”, on every file | The address in the `url` file you gave `--tsa` is wrong, or Brigalow can’t reach it. The log in the *Azure Deployment Guide*, section 13, names the server it tried. With more than one, none of them answers |
| The page doesn’t load, or says access is denied | Your address isn’t in `--allow`. Run the `app` stage again with every range you need |
| Microsoft says the reply address doesn’t match | Compare the app registration’s redirect address with `$B/auth/$ORG/entra/callback` |
| “You’re in so many groups that your organisation’s sign-in didn’t list them” | Give them a role on the **Users** page. To fix it for everyone, see *If people are in many groups* in the *Azure Deployment Guide*, section 6 |
| “Need admin approval” | Run the `az ad app permission grant` command in section 6.2 |
| “You don’t have access yet” | An administrator gives them a role on the **Users** page, or adds them to a group. Then they sign in again |
| “Sign-in didn’t finish” | They took more than five minutes, or their browser used the wrong account. They can choose **Use a different account** |
| A file says “The checks couldn’t finish” | Look for errors in the sandbox resource group, whose name ends in `-sandbox` |
| Every Office file or program says that, but scripts are fine | The sandbox image is old. Build it again as in section 5.3, then run the `app` stage |
| Brigalow says signing Office macros, or programs and installers, isn’t turned on | `--macros` or `--programs` was missing the last time the `app` stage ran. Add it to `$W/app-command` and run that again |
| A command returns `Forbidden` | You’re missing the role for that step, or your Azure CLI token is older than the group change |

**To check the groups,** run this in the same terminal window, or in a working session:

``` bash
ME=$(az ad signed-in-user show --query id -o tsv)
for role in admins custodians submitters approvers; do
  given=$(field entra "$role")
  real=$(az ad group show -g "brigalow-$role" --query id -o tsv)
  [ "$given" = "$real" ] && same="same ID" || same="DIFFERENT: entra.json has $given, Entra ID has $real"
  echo "$role: $same, you're a member: $(az ad group member check -g "$real" --member-id "$ME" --query value -o tsv)"
done
```

- **If an ID is different,** put the one from Entra ID in `$W/entra.json` and run `source "$W/app-command"`.
- **If you aren’t a member,** add yourself with `az ad group member add -g brigalow-admins --member-id "$ME"`.

Either way, run `az logout` and `az login`, then sign in to Brigalow again. Your old sign-in still has the old groups.

More problems that come up during an install:

| What you see | What to do |
|----|----|
| The tool says that **The last run had these in the –projects file** | An entry is missing from `projects.json`. Put it back. If you meant it, see section 12 |
| The tool says that the vault has a key that `state.json` **doesn’t know** | Your private folder is probably an older copy. Get the newest one. If there’s none, give the project another name in `projects.json`, and it gets a new key |
| A new project’s **Scripts** page says that files **can’t be signed here yet** | Its key or its policies aren’t there yet. **Policies** says what’s missing (section 12) |
| Nobody in a new project can upload, and **Policies** says that **no project has the ID** | Its ID in `projects.json` is wrong. Section 12 says how to correct it |
| **Keys** says that a key is **Off where it’s kept** | Somebody turned it off in the vault, or deleted it there. Turn it on again, and Brigalow signs what waits (*Administrator Guide*, guide 14) |
| `AuthorizationFailed` in section 5 | You need **Owner**, because the template assigns roles |
| `Waiting for Azure to let` a job read its passwords | Nothing. A new permission can take a few minutes, and the tool tries again by itself |
| Your organisation’s name is wrong on every page | In a working session (section 12), run `deploy --stage rename --organisation "The right name"`. It takes about a minute, nothing stops, and the audit log keeps both names. The name on the certificate is separate |
| `entra.json` has the wrong ID, or two roles with the same one | Nothing was changed. Making a group in section 6 failed, or one group was used twice. Look for the group in Entra ID, make it if it isn’t there, then run the rest of that step again. Each role needs its own group |
| `--allow` isn’t a range, or is part of a bigger one | Nothing was changed. A wrong number after the slash can let in far more than you meant. Write what the message suggests |
| `VaultAlreadyExists`, or a message about a deleted vault | You’ve installed in this resource group before. Use a different resource group name, or recover the old vault |
| `--work must be a private directory (0700)` | Run `chmod 700 "$W"` |
| Loading the certificate returns 422 | The certificate isn’t for this key, isn’t for code signing, or has expired. Load the signing certificate first in the list. If the reply says what Brigalow can’t check in the certificate, it can’t use that authority (section 9) |
| Activating the key returns 409 | The certificates don’t lead to `root.pem`. Load them again with every issuing certificate. If `root.pem` was wrong, replace it and run `app-command` first |
| Every script says **Couldn’t finish** | Look in the sandbox resource group. The usual causes are a quota for Container Instances or a policy that blocks them. If it’s empty, run `az provider register --subscription "$S" -n Microsoft.ContainerInstance --wait` |
| **Waiting to sign**, or “The timestamp service isn’t available”, on every file | The log names each server Brigalow tried. Use the query in section 13, and look for `host`. Then correct the `url` file you gave `--tsa`, and run `app-command` again |
| Every script waits for review | The checks are being careful. Try one that only prints text |
| Every Office file, program and installer waits for review | Nothing. A person always decides on those |

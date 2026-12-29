# Azure Deployment Guide 15 - When something goes wrong

| What you see | What to do |
|----|----|
| The page doesn’t load, or says access is denied | Your address isn’t in `--allow`. Run the `app` stage again with every range you need |
| Microsoft says the reply address doesn’t match | Compare the app registration’s redirect address with `$B/auth/$ORG/entra/callback` |
| “You’re in so many groups that your organisation’s sign-in didn’t list them” | Give them a role on the **Users** page. To fix it for everyone, see *If people are in many groups* in the *Azure Deployment Guide*, section 6 |
| “Need admin approval” | Run the `az ad app permission grant` command in section 6.2 |
| “You don’t have access yet” | Give them a role on the **Users** page, or add them to a group |
| “Sign-in didn’t finish” | They took more than five minutes, or their browser used the wrong account. They can choose **Use a different account** |
| A file says “The checks couldn’t finish” | Look for errors in the sandbox resource group, whose name ends in `-sandbox` |
| Every Office file or program says that, but scripts are fine | The sandbox image is old. Build it again as in section 5.3, then run the `app` stage |
| Brigalow says signing Office macros, or programs and installers, isn’t turned on | `--macros` or `--programs` was missing the last time the `app` stage ran. Add it to `$W/app-command` and run that again |
| A command returns `Forbidden` | You’re missing the role for that step, or your Azure CLI token is older than the group change |

More problems that come up during an install:

| What you see | What to do |
|----|----|
| `AuthorizationFailed` in section 5 | You need **Owner**, because the template assigns roles |
| `Waiting for Azure to let` a job read its passwords | Nothing. A new permission can take a few minutes, and the tool tries again by itself |
| Your organisation’s name is wrong on every page | In a working session (section 12), run `deploy --stage rename --organisation "The right name"`. It takes about a minute, nothing stops, and the audit log keeps both names. The name on the certificate is separate |
| `entra.json` has the wrong ID, or two roles with the same one | Nothing was changed. Making a group in section 6 failed, or one group was used twice. Look for the group in Entra ID, make it if it isn’t there, then run the rest of that step again. Each role needs its own group |
| `--allow` isn’t a range, or is part of a bigger one | Nothing was changed. A wrong number after the slash can let in far more than you meant. Write what the message suggests |
| `VaultAlreadyExists`, or a message about a deleted vault | You’ve installed in this resource group before. Use a different resource group name, or recover the old vault |
| `--work must be private (0700)` | Run `chmod 700 "$W"` |
| Loading the certificate returns 422 | The certificate isn’t for this key, isn’t for code signing, or has expired. Load the signing certificate first in the list. If the reply says what Brigalow can’t check in the certificate, it can’t use that authority (section 9) |
| Activating the key returns 409 | The certificates don’t lead to `root.pem`. Load them again with every issuing certificate. If `root.pem` was wrong, replace it and run `app-command` first |
| Every script says **Couldn’t finish** | Look in the sandbox resource group. The usual causes are a quota for Container Instances or a policy that blocks them. If it’s empty, run `az provider register --subscription "$S" -n Microsoft.ContainerInstance --wait` |
| Every script waits for review | The checks are being careful. Try one that only prints text |
| Every Office file, program and installer waits for review | Nothing. A person always decides on those |

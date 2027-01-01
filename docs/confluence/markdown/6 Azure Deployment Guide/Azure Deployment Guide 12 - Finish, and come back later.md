# Azure Deployment Guide 12 - Finish, and come back later

## 12.1 Finish the installation

1.  Remove yourself from `brigalow-custodians`. Custodians can’t upload or approve.
2.  Let people in. Either add them to `brigalow-submitters` and `brigalow-approvers`, or ask them to sign in once and give them a role on the **Users** page.
3.  Store the private folder. Delete `$W/root.key` if it exists, along with `session.txt` and `session.json`. Nothing left in it is secret, but the next upgrade uses whatever it says, so keep it where only your Azure operators can change it. Then delete the copy on your computer with `rm -r "$W"`.
4.  Open the site, sign in and upload a script.

Group changes reach a browser at the next sign-in. The Azure CLI can take about 90 minutes.

## 12.2 Open a working session

Do this whenever you come back to change something.

1.  Copy the private folder to your computer from wherever your team keeps it.
2.  In the top folder of the repository, run this. Change the first three values to yours:

``` bash
S=<subscription ID>
G=rg-brigalow
W=<path to the private folder>

az login
chmod -R go-rwx "$W"
output() { az deployment group show --subscription "$S" -g "$G" -n brigalow --query "properties.outputs.$1.value" -o tsv; }
deploy() { python3 deploy/azure/deploy.py --subscription "$S" --group "$G" --work "$W" --entra "$W/entra.json" "$@"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/$1.json" "$2"; }
R=$(output registryName)
ORG=$(field state org); PROJECT=$(field state project); KEY=$(field state script_key)
APP=$(field entra client_id)
B="https://brigalow.$(output domain)"
```

3.  To work with keys, policies or tokens, sign in to Brigalow too. Run the first block of commands in section 9, which makes `session.txt` and defines `api`. You get the roles you had when you last ran `az login`, so if you’ve just joined a group, run `az logout` and `az login` first.

When you finish, delete `session.txt` and `session.json`. If anything else in the folder changed, store the new copy. Then delete the folder from your computer.

## 12.3 Let more teams upload

A new installation has one project that people can upload to. This adds others, each with its own key, policies and choices. What you set up for the first one stays as it is. We haven’t tried this in Azure yet, only against a stand-in for it.

**This is how you get from one team to three:**

1.  As an administrator, open Brigalow’s **Overview** and choose **Create a project** for each new team. Copy the project ID from its page.

2.  In your private folder, write `projects.json`. It has an entry for each project **besides the first one**:

    ``` json
    [
      {
        "name": "payroll",
        "project": "22222222-2222-4222-8222-222222222222",
        "auto_policy": "payroll-auto",
        "review_policy": "payroll-review",
        "without_review": "plain"
      },
      {
        "name": "finance",
        "project": "33333333-3333-4333-8333-333333333333",
        "auto_policy": "finance-auto",
        "review_policy": "finance-review",
        "without_review": "nothing",
        "programs": true,
        "program_policy": "finance-programs"
      }
    ]
    ```

    | Field | What it is |
    |----|----|
    | `name` | A short name for you and the tool: small letters, numbers and dashes, 40 at most. The key is called `script-signing-` and this name. You can change it later, and the key keeps its name |
    | `project` | The project’s ID, from its page |
    | `auto_policy`, `review_policy` | The names that its two policies will have. Put the project’s name in them, so that nobody mixes them up. They may be the same as in another project |
    | `without_review` | What’s signed with no person reading it: `nothing`, `plain` or `reports`. You always have to say which |
    | `macros`, `programs` | `true` to accept Office files with macros, or programs and installers. Without them, this project doesn’t, whatever the first one does |
    | `macro_policy`, `program_policy` | Another review policy, only for those files. Leave them out to use `review_policy` |

    There can be 30 projects at most.

3.  Open a working session, add `--projects "$W/projects.json"` to `$W/app-command`, and run it. Leave it there:

    ``` bash
    source "$W/app-command"
    ```

    It makes a key for each new project in the vault, starts the site with the new settings, and ends with a list like this:

    ```text
    People can also upload to 2 projects besides the first one:
      payroll (22222222-2222-4222-8222-222222222222)
        Policies: payroll-auto and payroll-review. Signed with no person reading them: plain scripts that only read, calculate or print
        Key: script-signing-payroll, with this ID for the Keys page: 0b9c61f4-…
    ```

4.  **Store the private folder again.** `state.json` has the keys’ IDs now, and nothing else does until somebody adds the keys in Brigalow.

5.  For each project, a key custodian opens **Keys**, chooses **Add a key** for that project, and gives the ID from the list. Then they get it a certificate and activate it, as in section 9.

6.  An administrator makes each project’s policies on **Policies**, with its key and exactly the names in the file.

7.  Give people their roles in each project (*Administrator Guide*, guide 15). Groups can go in with `--teams` in step 3.

**Between steps 3 and 6,** Brigalow doesn’t take files for a new project, because they couldn’t be signed. People there read that on their **Scripts** page, and who has to do what first. **Policies** lists each project that isn’t ready, with the policies it’s waiting for. If one of those names is wrong, correct it in `projects.json`. For the first project, it’s `--policies`. Other projects go on as before.

**Check it worked.** Somebody in each team uploads a harmless script and downloads the signed copy. Nobody in another team sees it.

**To add one later,** put another entry in the file and do the same. The keys that are there already aren’t touched.

**To take one out,** let the files that wait there be decided first. Take its entry out of the file, and add `--project-gone <name>` to the command for this one run. Without that, the tool stops and changes nothing, because a line that’s deleted by accident would stop a team’s uploads. Nobody can upload there any more, and its key is disconnected. People still see what was sent, and can download it while the key is active on **Keys**. The key stays in the vault, and the tool remembers it: if the project comes back, it has the same key. To take all of them out, leave `--projects` out and add `--turn-off projects` once.

**When a team’s certificate ends,** replace its key with SOP 8 and `--for-project <name>`.

> **Warning:** **To stop a team’s key, disable it on Keys, and not in the vault.** If it’s off in the vault, that team’s files wait for up to a day and then fail. Brigalow still starts, as long as another project’s key works, and the other teams go on signing. **With only one project, it doesn’t start.** The *Administrator Guide*, guide 14, says who sees what. We’ve tried this against a stand-in for the vault, and not in Azure.

**What the tool refuses, before it changes anything:** two entries with the same project or name, the first project’s ID, something that isn’t an ID, one policy for two things that can’t share it, a field it doesn’t know, more than 30 projects, and a key’s name that the vault has and your private folder doesn’t know. That last one usually means that the folder is an older copy.

**What it can’t know** is whether the project and the policies exist. If the ID of a project is wrong, the site starts all the same, and nothing in its log says so. The team finds no way to upload. **Policies** says that no project has that ID, and **Users** may show it in place of a name. Compare it with the one on the project’s page. Correcting it counts as taking a project out, so add `--project-gone` with its name for that one run. The corrected project gets a new key, with a number after its name.

**A team’s build pipelines** go in `pipelines.json` under `projects` (*Administrator Guide*, guide 12).

Azure Artifact Signing is only for the first project. The others sign with keys in the vault.

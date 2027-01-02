# SOP 8 - Replace the signing key and certificate

| Procedure |  |
|----|----|
| Purpose | Move to a new key and certificate before the old certificate expires |
| Who | Key custodian, administrator, Azure operator, certificate authority, Windows team |
| When | Start two months before the certificate expires |
| Time | About an hour of work, spread over a few weeks. Nobody has to stop signing |

Both keys are connected during the change. Everything is signed with the old one until you switch, so it doesn’t matter how long your certificate authority takes.

> **Warning:** **If the certificate has already ended,** nothing new can be signed until step 10. The same steps work, so start at step 3 and ask your certificate authority to hurry.
>
> - **Files signed before still run** and can still be downloaded, if they have a timestamp.
> - **Files that were waiting for a reviewer are closed** within a few minutes, and whoever sent them is told. They have to be sent again after step 10. Builds that use `Send-ForSigning.ps1` do that by themselves on their next run.
> - **New uploads say *The signing certificate has expired*,** and builds fail with that reason. Tell the people who upload files.

> **Note:** We rehearsed these steps on a test site in Azure, with a throwaway certificate authority. Scripts were uploaded the whole time and none was refused. The new key took over within minutes of step 10. `docs/proof/key-change` has the results. We haven’t rehearsed going back to the old key.

**Set up the new key**

1.  Open **Keys** and check when the certificate ends. From 60 days before, there’s also a number next to **Keys** in the menu, and key custodians and administrators get an email if email is set up.

2.  Choose the key and look at **Timestamps**. If any files have none, they stop working on that date, so each has to be signed again first. Choose **See them**, then **Download for Excel**, and keep that list.

3.  Open a working session (*Azure Deployment Guide*, section 12). Step 4 restarts Brigalow. Files being checked start again by themselves, so they take a few minutes longer.

4.  Make the new key in the vault and connect it. Put the month in its name:

    ``` bash
    deploy --stage new-key --key-name script-signing-2027-02
    source "$W/app-command"
    ```

    **For a team’s own key,** add `--for-project` with the project’s name from `projects.json`, such as `--for-project payroll`. Do the same in step 12. In step 10, change the names in `projects.json` instead of `--policies`.

    The first command ends with the new key’s ID. Give it to your key custodian. **Store the private folder again**, because the ID is now in it.

5.  As a key custodian, open **Keys**, add the new key with that ID, and create a certificate request (*Administrator Guide*, guide 4). Use the same name as last time, so App Control rules that go by name keep working.

6.  Send the request to your certificate authority.

7.  When the certificate comes back, have the Windows team add it to *Trusted Publishers*. **Leave the old one there**, because files signed with it still need it. Wait until it’s on every computer. `Get-SigningReadiness.ps1` asks each one and lists those without it (*Administrator Guide*, guide 9). Give it the new certificate’s thumbprint, which Windows shows on the certificate’s **Details** tab. **A computer that doesn’t have it yet refuses every script signed after step 10,** and goes on running the old ones.

    ![Where the certificates go in Group Policy. You should see both, the old one and the new one](images/group-policy-gp-trusted-publishers.png)

    *Figure 1. Where the certificates go in Group Policy. You should see both, the old one and the new one*

8.  As a key custodian, load the certificate on the key’s page. Check who it’s issued to and when it ends, then activate the key. If your site asks for a second person, another key custodian does that last part. Nothing uses it yet. Every administrator and key custodian gets an email about it.

**Switch to it**

9.  As an administrator, open **Policies** and create two policies with the new key, such as `scripts-auto-2027-02` and `scripts-review-2027-02`. Copy the other settings from the ones you use now, whose **Limits** column says **In use for uploads that pass every check** and **In use for uploads a person has to approve** (or **In use for scripts a person has to approve**). **If any say *In use for programs*, *In use for Office macros* or *In use for Office macros and programs*, make a new one of each of those too.** Otherwise those files go on using the old key, and can’t be signed once it ends.

    **If builds use API tokens, make their new ones now,** with the new automatic policy’s ID (*Administrator Guide*, guide 12). They get nothing signed until step 10, so keep them ready, and don’t put them in place yet. **Users** lists the tokens that work now, with who made each one.

10. If your site asks for a second person, check on **Policies** that all the new ones are confirmed. Put the new names in `--policies` in `$W/app-command`, and in `--program-policy` and `--macro-policy` if it has them. If pipelines use Brigalow, put the new automatic policy’s ID in `pipelines.json` too. Then run `source "$W/app-command"`. New uploads now use the new key.

11. **Straight away, put the new API tokens in place.** Until then, whatever those builds send ends as **Couldn’t finish**, and says that they’re set up for a policy that uploads don’t use now. Nothing is lost: `Send-ForSigning.ps1` sends the same files again on its next run. On **Users**, an old token says that nothing it sends gets signed. Turn each one off once nothing uses it. Then upload a harmless script, and check that it’s signed with the new certificate.

**A week later**

12. Files that were already waiting for a reviewer still use the old key, and close by themselves if its certificate ends first. Whoever sent them gets an email if email is set up, and the file’s page says that there’s a working key now and to upload it again. Open its page from **Keys** and look at **Still to sign**. When it says **Nothing**, disconnect the key from the vault:

    ``` bash
    deploy --stage finish-key
    source "$W/app-command"
    ```

    Then store the private folder again.

13. Leave the old key **active** on the **Keys** page for as long as people need to download files it signed. It can’t sign anything new, because it’s no longer connected. Brigalow doesn’t warn you about its certificate any more.

14. Sign the files on your list from step 2 again. Upload the originals, because Brigalow doesn’t accept a script, program or installer that’s already signed.

**Check it worked.** A newly signed script and an old one both show `Valid` on a normal computer. If you sign programs, a new one and an old one both run where App Control is on. **Policies** shows the new ones as **In use for uploads that pass every check** and **In use for uploads a person has to approve** (or **In use for scripts a person has to approve**, **In use for programs**, **In use for Office macros** or **In use for Office macros and programs** if you use separate policies for those).

**If it goes wrong.** Before step 10, nothing has changed for anyone. After it, put the old names back in `--policies` and run the app command. Brigalow signs with the old key again, as long as you haven’t done step 12.

**Record.** Both certificates’ serial numbers and dates, the key IDs, and who took part.

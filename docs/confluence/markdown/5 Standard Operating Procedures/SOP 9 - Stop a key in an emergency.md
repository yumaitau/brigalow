# SOP 9 - Stop a key in an emergency

| Procedure |  |
|----|----|
| Purpose | Stop a signing key being used, when you think someone may be misusing it |
| Who | Key custodian. The security team decides |
| When | Straight away |
| Time | 10 minutes to stop signing. Longer to clean up |

> **Danger:** Disabling a key is permanent. You’ll need a new key and certificate afterwards. If you aren’t sure, the security team should decide, but don’t wait long. A new certificate costs less than a bad signature.

**Get ready before you ever need this**

- Choose two people who can do step 1. They need the **Key Vault Contributor** role on the vault, which can’t sign or read passwords. If you use temporary access, make sure they can turn it on without waiting for someone.
- Choose two key custodians who can do step 2, and leave command-line sign-in on.
- Practise on the test site. Step 1 can be undone there. Step 2 can’t.

**Stop signing**

1.  **Fastest: cut Brigalow off from the vault.** This works even if someone controls Brigalow’s server or has stolen its identity. The vault accepts connections only from Brigalow’s network, and Brigalow isn’t allowed to reconnect itself.

    ``` bash
    az login
    S=<subscription ID>
    G=<resource group>
    V=<vault name>
    C=$(az keyvault show --subscription "$S" -n "$V" \
      --query "properties.privateEndpointConnections[0].id" -o tsv)
    az keyvault private-endpoint-connection reject --subscription "$S" -g "$G" \
      --vault-name "$V" -n "${C##*/}"
    ```

    We rehearsed this on Azure on 23 December 2026. The site couldn’t sign from that moment, and the vault refused everything within a minute. The site itself also closed. From version 1.98 it should stay open unless it restarts, so you can do step 2 straight away. We haven’t tried that on Azure. Your SIEM still has the audit log.

    **To connect it again,** once your security team agrees, use the same window. If you’ve closed it, run the commands above again first, all but the last one. If Azure says the connection is `Updating`, wait a minute and run it again:

    ``` bash
    az keyvault private-endpoint-connection approve --subscription "$S" -g "$G" \
      --vault-name "$V" -n "${C##*/}"
    ```

    In our rehearsal, the site was back in half a minute, without a restart.

    > **Warning:** **Files that were approved in the meantime are waiting, and Brigalow signs them as soon as the vault answers.** They can also be harmless files that nobody had to approve. If the key isn’t fine, do step 3 before you connect it again.

2.  **To keep the site running, disable the key in Brigalow instead.** Do this if you trust the server and the problem is a person or a file. Sign in as a key custodian, open **Keys**, choose the key, then choose **Disable key** and confirm.

    ![Brigalow asks before it disables a key](images/key-disable.png)

    *Figure 1. Brigalow asks before it disables a key*

    Nothing more can be signed with it through Brigalow, and nobody can download files it signed. **This can’t be undone.** If you’ve just joined the custodians group, sign out of Brigalow and sign in again first.

    **On Azure, the key stays on in the vault.** Brigalow may sign with it there, but isn’t allowed to change it. Its page in Brigalow names the key and its version.

    ![The key’s page says what’s still on in Azure](images/key-still-on.png)

    *Figure 2. The key’s page says what’s still on in Azure*

    > **Warning:** **Don’t turn it off in the vault yet.** If only one project has keys, Brigalow can’t start while it’s connected to one that’s off, so the next restart or upgrade would take the site down. Make a new key and switch to it first (SOP 8). Its `finish-key` step disconnects the old one. If several projects have keys, the site starts as long as another project’s key works, and only this project can’t sign. Brigalow goes on asking the vault for the key, though, and `/healthz` counts it under `keys_off`. Then someone who manages the vault opens it in the Azure portal, chooses **Keys**, the key and that version, sets **Enabled** to **No**, and saves. If you can’t wait for that, cut the vault off instead, as in step 1. That stops all signing.

    Each file’s page says why, and tells people to ask your security team about copies they already have:

    ![What people see once the key is off](images/key-off.png)

    *Figure 3. What people see once the key is off*

    Files still waiting for a reviewer can’t be signed either. Brigalow says how many there are before you confirm. Brigalow then closes them by itself within a few minutes, and tells whoever sent them. **Ask reviewers not to reject them,** because a build would take that as a no to the file. Ask people to upload them again once there’s a new key. Builds that use `Send-ForSigning.ps1` send them again by themselves. Until then, **Scripts** and **Folders** ask people to wait.

3.  If you did step 1 and the key turns out to be fine, connect the vault again with the `approve` command in step 1. If the key isn’t fine, try step 2 while the vault is still cut off, because turning the key off doesn’t need the vault. Then reconnect it once the server is safe.

    If the site restarts, it can’t open without the vault. In that case, reconnect it once the server is safe and do step 2 in the same minute. Brigalow goes back to each waiting file within ten minutes, so it can sign some of them first. Step 4 finds those.

**Find out what was signed**

If you can still open Brigalow and you trust the server, start with **Keys**, choose the key, then **See the files it signed**. You need to be an administrator, approver or auditor. **Download for Excel** gives you the list. The next two steps don’t rely on the server, so do them as well.

4.  Get every signature Brigalow asked for. In your SIEM:

    ```kusto
    let names = Brigalow_CL | where Action == "script.uploaded" | project Subject, Script = tostring(Details.name);
    Brigalow_CL
    | where Action in ("request.signed", "request.failed", "request.waiting", "key.csr")
    | join kind=leftouter names on Subject
    | project TimeGenerated, Action, Script, Subject
    | order by TimeGenerated desc
    ```

5.  Get every signature the vault made, and compare the number and times:

    ```kusto
    AZKVAuditLogs
    | where OperationName == "KeySign"
    | summarize Signatures = count() by bin(TimeGenerated, 1h), CallerIpAddress
    ```

    A signature in the vault’s list with nothing in Brigalow’s at that time is the one to worry about. `request.waiting` usually means that Brigalow used the key, but a service didn’t answer, so nobody got that signature and the file is signed again later. If its reason is `revocation_unknown`, the key wasn’t used. If it was the signing service that didn’t answer, there can be more of those than entries.

**Decide about computers**

6.  If nothing bad was signed, leave the old certificate trusted. Files that are already signed keep working.
7.  If something bad was signed, or you can’t tell, stop trusting the certificate. **Everything signed with it stops working,** so tell people first.
    - **Scripts and macros:** remove the certificate from *Trusted Publishers* and add it to *Untrusted Certificates* on every computer. Both are in Group Policy, under Public Key Policies.

      ![The certificate under Untrusted Certificates](images/group-policy-gp-untrusted.png)

      *Figure 4. The certificate under Untrusted Certificates*

    - **Programs and installers:** take the rule that trusts the certificate out of your App Control policy. The policy keeps its own list, separate from the one above. Where App Control isn’t on, Windows runs them whatever you do to the certificate, so find them and remove them.

    - Ask your certificate authority to revoke it as well.

**Get going again**

8.  Follow SOP 8 from step 3 to make a new key and switch to it, then sign the files people need most.

**Check it worked.** Uploading a script no longer gets a signature. If you removed trust, an old signed script is refused on a test computer, and an old signed program is blocked where App Control is on. Windows now says `NotTrusted` about the script:

![Windows 11 refuses a signed script, because its certificate isn’t trusted any more](images/group-policy-certificate-not-trusted.png)

*Figure 5. Windows 11 refuses a signed script, because its certificate isn’t trusted any more*

**Record.** An incident report with the times, who decided, both lists of signatures, and any that didn’t match.

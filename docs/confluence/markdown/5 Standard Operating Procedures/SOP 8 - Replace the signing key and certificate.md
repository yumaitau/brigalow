# SOP 8 - Replace the signing key and certificate

| Procedure |  |
|----|----|
| Purpose | Move to a new key and certificate before the old certificate expires |
| Who | Key custodian, Azure operator, certificate authority, Windows team |
| When | Start two months before the certificate expires |
| Time | A maintenance window, plus waiting for the certificate authority |

> **Warning:** **We haven’t rehearsed this on Azure yet.** Do it on your test site first and correct these steps if you need to. The deployment tool works with one script key at a time, so nobody can get anything signed between steps 4 and 9. Ask your certificate authority for a quick turnaround on the day.

**Two months before**

1.  Check the expiry date. On any computer with a signed script:

    ``` powershell
    (Get-AuthenticodeSignature .\Any-Signed-Script.ps1).SignerCertificate.NotAfter
    ```

2.  Find out whether your signed files have timestamps. If they don’t, every one has to be signed again before that date. Make a list now.

**In the maintenance window**

3.  Tell people that signing is paused. In **Approvals**, approve or reject everything that’s waiting. Then open a working session (*Azure Deployment Guide*, section 12).

4.  Make a new key in the vault, with its own name and a new ID in Brigalow. Put the month in the name:

    ``` bash
    cp "$W/state.json" "$W/state-before.json"
    python3 - "$W/state.json" <<'PY'
    import json, sys, uuid
    path = sys.argv[1]
    state = json.load(open(path))
    state["script_key"] = str(uuid.uuid4())
    state["script_key_name"] = "script-signing-2027-02"
    json.dump(state, open(path, "w"))
    PY
    KEY=$(field state script_key)
    deploy --stage prepare
    ```

5.  Choose new policy names and put them in `--policies` in `$W/app-command`. Run it.

6.  As a key custodian, open **Keys**, add the new key with its ID, and create a certificate request (*Administrator Guide*, guide 4). Use the same name as last time, so App Control rules that go by name keep working.

7.  Send the request to your certificate authority. When the certificate comes back, have the Windows team add it to *Trusted Publishers* **before** you go on. **Leave the old one there**, because files signed with it still need it.

    ![Where the certificates go in Group Policy. You should see both, the old one and the new one](images/group-policy-gp-trusted-publishers.png)

    *Figure 1. Where the certificates go in Group Policy. You should see both, the old one and the new one*

8.  On the key’s page, import the certificate, check its dates and activate the key. Then, as an administrator, open **Policies** and create the two new policies with the new key. If pipelines use Brigalow, put the new automatic policy’s ID in `pipelines.json` and run `$W/app-command` again, and replace any API tokens.

9.  Upload a harmless script and check that it’s signed with the new certificate. Tell people that signing is back.

**Afterwards**

10. If your old files have no timestamps, sign them again. Upload the originals, because Brigalow doesn’t accept a script, program or installer that’s already signed.
11. Leave the old key **active** in Brigalow for as long as people need to download files it signed. It can’t sign anything new, because it’s no longer connected to the vault.

**Check it worked.** A newly signed script and an old one both show `Valid` on a normal computer. If you sign programs, a new one and an old one both run where App Control is on.

**If it goes wrong.** Copy `state-before.json` over `state.json`, put the old names back in `--policies`, and run the app command. Brigalow goes back to the old key, which is still in the vault. We haven’t rehearsed that either.

**Record.** Both certificates’ serial numbers and dates, the key IDs, and who took part.

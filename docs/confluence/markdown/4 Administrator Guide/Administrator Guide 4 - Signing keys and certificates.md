# Administrator Guide 4 - Signing keys and certificates

![The life of a signing key](images/key-life.png)

*Figure 1. The life of a signing key*

Only a key custodian can move a key from one stage to the next:

| Stage | What it means |
|----|----|
| **Not active yet** | The key exists in the HSM, and Brigalow knows about it. It can’t sign yet |
| **Ready to activate** | Your authority’s certificate has been loaded and matches the key |
| **Active** | It can sign |
| **Disabled** | It can never sign again, and people can’t download files it signed |
| **Retired** | Closed. Kept so old records still make sense |

![The Keys page. One certificate ends soon, and another renews itself](images/keys.png)

*Figure 2. The Keys page. One certificate ends soon, and another renews itself*

Administrators and auditors can open **Keys** too, but can’t change anything there. From 30 days before a certificate ends, a number appears next to **Keys** in the menu.

## 4.1 Add a key

You need the Key custodian role.

1.  On Azure, make the key first and add it to the server’s settings (*Azure Deployment Guide*, section 9). With your own HSM, Brigalow makes the key for you.

2.  Open **Keys** and go to **Add a key**. Choose the project. On Azure, enter the key’s ID from the settings. Otherwise, choose what the key is for and leave the algorithm on RSA-3072.

3.  Choose **Add key**. The key’s own page opens.

4.  Enter the name for the certificate, such as `CN=Example Code Signing, O=Example`, and choose **Create certificate request**. Send the result to your certificate authority.

5.  When the certificate comes back, paste it into **Certificate you were sent** and choose **Import certificate**.

6.  Check who it was issued to and when it ends. **You can’t change it after the next step.** Then choose **Activate key**.

    ![A key that’s ready to activate, with its certificate below](images/key-next.png)

    *Figure 3. A key that’s ready to activate, with its certificate below*

7.  Ask an administrator to create a policy that uses the key.

A key for Azure Artifact Signing has no request to send. Choose **Get the certificate from Artifact Signing** instead of steps 4 and 5.

## 4.2 Renewing a certificate

Brigalow never puts a second certificate on a key that’s in use. When a certificate is due to expire, you make a new key, get a certificate for it, and move the policies across. Start **two months** before it expires, because your certificate authority and your Windows team both need time.

> **Warning:** On Azure, the deployment tool works with one script key at a time. Nobody can get anything signed between switching to the new key and loading its certificate, so plan a maintenance window. SOP 8 covers it. We haven’t rehearsed that procedure on Azure yet.

## 4.3 If a key might be compromised

The key can’t be copied out of the HSM, but someone who took over the server could ask it to sign things. Follow SOP 9 straight away. In short: disable the key, find out what it signed, then decide whether to stop trusting the certificate.

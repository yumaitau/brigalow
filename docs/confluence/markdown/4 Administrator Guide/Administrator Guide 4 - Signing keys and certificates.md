# Administrator Guide 4 - Signing keys and certificates

![The life of a signing key](images/key-life.png)

*Figure 1. The life of a signing key*

| Stage | What it means | Who moves it on |
|----|----|----|
| **Generated** | The key exists in the HSM and is registered. It can’t sign yet | Key custodian |
| **Certificate issued** | Your authority’s certificate has been loaded and matches the key | Key custodian |
| **Active** | It can sign | Key custodian |
| **Disabled** | It can never sign again, and people can’t download files it signed | Key custodian |
| **Retired** | Closed. Kept so old records still make sense | Key custodian |

There’s no page for keys. Custodians use the API, with the commands in the *Azure Deployment Guide* and the procedures.

## 4.1 Renewing a certificate

Brigalow never puts a second certificate on a key that’s in use. When a certificate is due to expire, you make a new key, get a certificate for it, and move the policies across. Start **two months** before it expires, because your certificate authority and your Windows team both need time.

> **Warning:** On Azure, the deployment tool works with one script key at a time. Nobody can get anything signed between switching to the new key and loading its certificate, so plan a maintenance window. SOP 8 covers it. We haven’t rehearsed that procedure on Azure yet.

## 4.2 If a key might be compromised

The key can’t be copied out of the HSM, but someone who took over the server could ask it to sign things. Follow SOP 9 straight away. In short: disable the key, find out what it signed, then decide whether to stop trusting the certificate.

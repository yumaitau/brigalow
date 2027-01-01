# Azure Deployment Guide 7 - Protect sign-in

Brigalow trusts Entra ID to decide who someone is, so the rules you set there matter as much as anything in Brigalow.

| Protection | Where | What to set |
|----|----|----|
| **Multi-factor authentication** | Conditional Access | Require it for the Brigalow app. Use phishing-resistant methods, such as passkeys, for administrators, approvers and custodians |
| **Managed computers only** | Conditional Access | Require a compliant device for the Brigalow app |
| **Temporary access** | Privileged Identity Management | Make people *eligible* for the administrator and custodian groups, for a few hours at a time, with a reason |
| **Regular review** | Access reviews | Check all four groups every three months |
| **Know when groups change** | Entra ID’s audit log, sent to your SIEM | Alert when anyone joins the administrators, approvers or custodians group. Brigalow can’t see these changes |

To add the first two:

1.  In the Microsoft Entra admin centre, open **Conditional Access** and choose **New policy**.
2.  Under **Users**, choose **All users**, and leave out your emergency access account. Don’t choose only the Brigalow groups, because people can also be given roles inside Brigalow.
3.  Under **Target resources**, choose the **Brigalow** app.
4.  Under **Grant**, choose **Require authentication strength**, then **Phishing-resistant MFA**, and **Require device to be marked as compliant**. If some people can’t use a passkey or a smart card yet, make a second policy for them with **Require multifactor authentication**, and never for administrators, approvers or custodians.
5.  Set the policy to **Report-only** first. Check in the sign-in logs that it applies to people opening Brigalow, then turn it on.

These need Entra ID P1. Temporary access and access reviews need P2 or Entra ID Governance. Without them, security defaults still give you basic multi-factor authentication.

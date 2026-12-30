# 0005: Azure Artifact Signing as an optional, pinned signer

Date: 2026-12-23. Status: accepted.

## Decision

1. Brigalow can sign with Azure Artifact Signing certificate profiles, next to Key Vault keys. Each registered key belongs to exactly one of them, and neither stands in for the other.
2. Microsoft replaces the certificate about once a day, so Brigalow pins what doesn't change: the profile's own EKU and a root certificate the operator configured. A key custodian accepts both at registration, and they are checked again on every signature.
3. Each signing request records the certificate that made its signature.
4. One profile serves one purpose. Two Brigalow keys can't share a profile, because a direct digest request could then produce the same publisher signature that scanned scripts get.
5. Each try submits a signing request once. If the answer is lost, nobody gets that signature. A fingerprint sent to be signed then fails. An uploaded file waits, and Brigalow tries again for up to 24 hours (changed on 2026-12-31). Every try signs the same approved file, so nothing else can come of it. The service's log can show more signatures than Brigalow's.
6. If Artifact Signing is down, uploaded files that use it wait in the same way, and fingerprints fail. Brigalow stays up and Key Vault keys keep working.
7. The timestamp service must still use HTTPS and a pinned signer. SHA-384 and SHA-512 timestamps are now accepted, because public services use them.

## Why

Artifact Signing removes the work of running a private CA, and a Public profile is trusted by Windows without extra setup. Its certificates last 72 hours, so pinning one certificate, as Brigalow does for its own keys, can't work.

## Location

Artifact Signing has no Australian region. On 2026-12-23 Justin approved using the closest one for this service only. That is Japan East. Everything else stays in Australia. What leaves Australia is the SHA-256 digest being signed, never the script or file, plus a hash of the signature sent to the timestamp service.

## Limits

- Microsoft requires a person to complete identity validation in the Azure portal. Brigalow can't automate it.
- A Private profile is trusted only on computers where you install its root.
- PowerShell's `AllSigned` policy trusts one exact publisher certificate, so daily replacement breaks it. Keep using an HSM key for those computers. App Control rules that name the profile's EKU do work ([evidence](../proof/app-control/README.md)). See [the script portal](../script-portal.md#artifact-signing-and-allsigned).
- Microsoft's issuing certificates have no usage list (EKU). Brigalow now accepts that, as RFC 5280 does, but still rejects an issuer whose list leaves out code signing, and still requires code signing on the signing certificate itself.
- Signatures must be timestamped, or they stop verifying when the 72-hour certificate expires.
- Microsoft's timestamp service signs with several certificates in turn, so it doesn't work with Brigalow's single pinned signer. Use one that keeps a stable signer.

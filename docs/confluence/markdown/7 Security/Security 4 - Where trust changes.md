# Security 4 - Where trust changes

![Trust boundaries](images/boundaries.png)

*Figure 1. Trust boundaries*

| Boundary | What crosses it | How it’s controlled |
|----|----|----|
| **B1** Build machines to Brigalow | Files or fingerprints, and an identity | Short-lived identity from the build system, checked against exact rules. Or an API token tied to one project and policy |
| **B2** Browsers to Brigalow | Pages, uploads and decisions | HTTPS, session cookies, a check that each change came from our own page, and no code from other sites |
| **B3** Brigalow to the HSM | Fingerprints to sign | Managed identity that can read keys and sign, and nothing else. Every signature is checked before it’s used |
| **B4** Brigalow to the database | Everything it stores | Encrypted connection. A login that can’t change or delete audit entries. The database also refuses a query for the wrong organisation, which guards against mistakes in our code |
| **B5** Brigalow to timestamps, SIEM, gates, email and threat feeds | Fingerprints, audit entries, small signed messages, emails. Threat lists come back | HTTPS or TLS with a checked certificate. No redirects. Addresses come only from the operator |
| **B6** Operators to Brigalow | Settings, database changes | A separate database login that never reaches the website |
| **B7** Brigalow to the sandbox | One uploaded file, and a report coming back | The sandbox is treated as hostile. See section 6 |

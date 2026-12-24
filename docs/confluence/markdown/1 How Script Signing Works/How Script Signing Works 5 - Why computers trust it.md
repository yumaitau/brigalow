# How Script Signing Works 5 - Why computers trust it

A certificate is only as good as whoever vouches for it. A computer checks that by following a short chain.

![Why a computer trusts the signature](images/sign-trust.png)

*Figure 1. Why a computer trusts the signature*

Your IT team puts two public certificates on every computer, once:

| Certificate | Where it goes | What it does |
|----|----|----|
| **Root** | Trusted Root Certification Authorities | Tells Windows that your certificate authority is genuine |
| **Script signing** | Trusted Publishers | Tells Windows to run this publisher’s scripts, and Office to run its macros, without asking |

Both are public, so sending them out doesn’t put anything at risk. The private key never leaves the HSM.

If you use App Control, its policy also needs a rule that names your certificate.

> **Warning:** Only your own computers trust these signatures. At another organisation, a script you send shows as `UnknownError`, and Windows says a program’s publisher is unknown, unless they choose to trust your certificate. That’s normal for a private certificate authority.

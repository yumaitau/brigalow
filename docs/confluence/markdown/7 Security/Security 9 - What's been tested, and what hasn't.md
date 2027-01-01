# Security 9 - What's been tested, and what hasn't

## 9.1 Tested

| What | How |
|----|----|
| The controls in section 5 | More than 300 automated tests, against a real database, a software HSM and a test identity provider. All of them have to pass before a change is accepted |
| The whole flow | On 24 December 2026, we used the live Azure test site with five test accounts, from five Windows Server 2025 computers in one domain, to upload, review, reject, sign, share and run files. Each account could do only its own job, and a blocked one couldn’t get back in. We ran the accounts ourselves, mostly with scripts |
| The sandbox’s network | A script on the live test site tried Azure’s DNS and metadata services and the internet. Nothing got through |
| Restoring the database | A real restore on Azure. Every audit entry was there |
| Script signatures | Checked with OpenSSL and `osslsigncode`, which are independent of Brigalow, and on Windows PowerShell 5.1 |
| Program and installer signatures | `osslsigncode` accepts them and works out the same fingerprints, including for the real 7-Zip installer and programs. A test in every build repeats this with sample files. Signed ones also ran on Windows |
| Reading programs and installers | Every build feeds deliberately damaged ones to the code that reads them |
| App Control and `AllSigned` | On Windows Server 2025. The next section has the results |
| Changing signed files | We changed signed scripts in more than ten ways on Windows 11. None with different code ran. We also changed a program and an installer in five ways. Windows noticed all but one, data added inside the program’s signature, and a Windows setting catches that |
| Audit log | Verified on the live test site. An edited copy was refused |
| SIEM delivery | To Microsoft Sentinel. All 431 entries arrived with the same fingerprints |
| Email | A real review email, sent from a Microsoft 365 mailbox in another tenant without a password. The reviewer received it |
| Source code | An AI-assisted review on 12 November 2026. It found one problem, now fixed. The script portal, Azure signing, command-line sign-in, user pages, SIEM feeds, email, threat lists, Office macros, and programs and installers were added after that and weren’t part of it |
| Signed macros | Opened in Excel, Word and PowerPoint 2024 on 24 December 2026, with the strictest settings on. Signed files ran, and unsigned, altered and untrusted ones didn’t. A form in a signed workbook was shown and used. Excel in Microsoft 365 Apps gave the same results on Windows 11. Excel and PowerPoint there ran unsigned add-ins that were already installed, until we set the policy that stops them |
| Reading Office files | Brigalow works out the same fingerprint as Microsoft’s own tool for four files made in Office 2024. We fed it 15,015 deliberately damaged files on 23 December 2026 with no failures, and every build repeats a shorter run |
| Known flaws in Rust components | Checked in every build |
| Secrets in the source code | Scanned before every change to the main version |

## 9.2 What Windows did

| File | `AllSigned` by Group Policy | `AllSigned` and App Control |
|----|----|----|
| Signed script | Runs | Runs |
| Unsigned or altered script | Refused | Refused |
| Unsigned script, started with `-ExecutionPolicy Bypass` | Refused | Refused |
| Unsigned text, piped into PowerShell | **Runs, with full access** | Runs, but restricted |
| Signed program | Runs | Runs |
| Unsigned program, or a signed one that’s been altered | **Runs** | Blocked |
| Signed installer, run by an administrator | Not tested | Installs |
| Unsigned installer, or a signed one that’s been altered | Not tested | Refused, error 1625 |

- **Windows doesn’t check a program’s signature by itself.** Without App Control, signing a program changes nothing about what can run.
- **PowerShell 7 ignores the Windows PowerShell setting,** and needs its own. On Windows 11 it ran unsigned scripts until we set that. Use 7.6, because 7.7.1 refused signed scripts as well.
- **Set `AllSigned` by Group Policy.** When it’s set on the computer itself, `-ExecutionPolicy Bypass` gets past it.

![Windows runs the signed script and refuses the unsigned one, even with Bypass](images/windows-lab-scripts-user.png)

*Figure 1. Windows runs the signed script and refuses the unsigned one, even with Bypass*

![App Control stops an unsigned program](images/windows-lab-app-control-stops-unsigned.png)

*Figure 2. App Control stops an unsigned program*

The *Test Evidence* document has the full results and more pictures.

## 9.3 Not tested

| What | Why it matters |
|----|----|
| **A penetration test by an outside company** | Someone who didn’t build it will find things we didn’t |
| **An independent review of the script portal** | It’s the newest and most exposed part |
| Signed macros in Word and in PowerPoint presentations in Microsoft 365 Apps, in 32-bit Office, and in versions before 2024 | They may behave differently. SOP 19 has the test |
| App Control sent by Group Policy or Intune | We loaded a test policy on each computer. A real one needs its own design, and time in audit mode |
| Other makers’ software, signed and run on Windows | We wrote the program and installers we ran there |
| Splunk, syslog and HTTPS feeds with real products | We used a stand-in |
| A real feed of harmful files and addresses | We used a stand-in, including outages and wrong answers. MITRE ATT&CK is connected for real, but has no files or addresses |
| Teams in a real organisation | We’ve tried them with made-up people and our own test sign-in service. The options for groups and for more projects in the Azure tool haven’t been tried in Azure |
| Heavy use by many people at once | We’ve tested size and limits, and one person sending 120 files. We haven’t tested hundreds of users |
| The production design in the *Azure Deployment Guide* | The Azure tool has options for most of it, and nobody has deployed them yet |
| Physical HSMs from other vendors | We tested with software that behaves like one |

## 9.4 Not claimed

Brigalow isn’t certified or assessed under FIPS 140, Common Criteria, IRAP or any other scheme. Azure services have their own certifications, which don’t carry over to Brigalow.

# Scan an existing folder of scripts, macros and programs

Before turning on Windows App Control or Office's trusted-publisher macro policies, most organisations have hundreds or thousands of existing files across file shares and repositories. `brig scan` inventories a folder offline and tells you which files are already signed, which Office macros still use a legacy V1/V2 signature, which files need human review, and which files have high-risk patterns that Brigalow will block.

## Basic scan

```bash
brig scan /path/to/scripts-and-macros
```

By default `brig scan` prints a table summary. Use `--format` and `--output` to write machine-readable or assessor-ready reports (existing output files are never overwritten):

| Format | Flag | Intended use |
| --- | --- | --- |
| Table | `--format table` | Quick terminal triage |
| HTML | `--format html --output readiness.html` | Self-contained executive signing-readiness and backlog report |
| CSV | `--format csv --output backlog.csv` | Spreadsheet tracking (formula-injection protected) |
| JSON | `--format json --output backlog.json` | Automation, SIEM or service-desk ingestion |
| SARIF | `--format sarif --output backlog.sarif` | GitHub Code Scanning, Azure DevOps and CI dashboards (SARIF v2.1.0) |

## What `brig scan` checks

`brig scan` walks a file or directory without following symlinks and enforces the same file-size limits as the Brigalow server (20 MB for scripts and Office files, 50 MB for programs and installers):

- **PowerShell scripts (`.ps1`, `.psm1`, `.psd1`)**: checks encoding (UTF-8 with BOM, UTF-16 LE, or ASCII), detects existing Authenticode signature blocks and extracts the publisher Common Name, and runs offline static triage rules with MITRE ATT&CK technique IDs.
- **Office macro files (`.docm`, `.dotm`, `.xlsm`, `.xltm`, `.xlam`, `.pptm`, `.potm`, `.ppam`)**: inspects the VBA project and package relationships, distinguishes **Unsigned**, **Legacy V1/V2 (upgrade to V3)**, and **Signed (Office V3)** states, and runs Brigalow's VBA static rules.
- **Windows programs and installers (`.exe`, `.dll`, `.msi`)**: detects existing Authenticode signatures (naming the publisher), flags Windows drivers or patches that cannot be signed, and runs Brigalow's PE/MSI static inspection rules.

## Queueing eligible files to Brigalow

Once you have reviewed the report, you can queue eligible unsigned or legacy V1/V2 files to a Brigalow script portal project without approving anything:

```bash
export BRIGALOW_TOKEN="<your API token or CLI token>"
brig scan \
  --format html --output queued-report.html \
  --submit \
  --server https://signing.example \
  --org <organisation UUID> \
  --project <project UUID> \
  --reference CHG0012345 \
  /path/to/backlog
```

Safety rules enforced by `--submit`:
- **High-risk files are never submitted.**
- **Already-signed V3 macros and Authenticode-signed scripts/programs are skipped.**
- **Programs require `--origin "<where these files came from>"`** so reviewers always see provenance.
- **There is no bulk approve action.** Every risky script, Office macro, and program queued through `--submit` still requires an individual human decision in Brigalow's review queue.

## Limits

`brig scan` performs offline static triage only. It is **not** a compliance certification, antivirus scan, or dynamic sandbox verdict. Always run files through Brigalow's portal (antivirus, sandbox detonation, threat-list comparison, and human review) before signing.

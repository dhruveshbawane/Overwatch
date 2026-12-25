# Overwatch

Overwatch is a Python pipeline that collects findings from Tenable Nessus, links each one to an asset, ranks them by severity and asset criticality, and publishes the result as an interactive HTML dashboard.

I built it as a hands-on lab project to learn how vulnerability management works after the scanner has finished.

**[Open the live dashboard](https://dhruveshbawane.github.io/Overwatch/)** | [Project report (PDF)](Overwatch-Project-Report.pdf) | [Source code](https://github.com/dhruveshbawane/Overwatch) | [Cybersecurity portfolio](https://dhruveshbawane.vercel.app/)

![Overwatch dashboard showing severity totals, scanned assets and top priority findings](docs/images/dashboard.png)

## Why it exists

A scan can return hundreds of findings. The raw list does not say which system matters most or what to review first. Overwatch adds that context: which asset is affected, how important the asset is, and where each finding ranks.

## Features

- Downloads scans through the Nessus REST API, host by host, so every finding keeps its asset.
- Normalizes severity, CVSS, VPR, EPSS, CVE and CWE references, exploit data and remediation text.
- Ranks findings with a simple, visible formula.
- Shows a description, recommended remediation and references for every finding.
- Marks findings with CVEs in the CISA Known Exploited Vulnerabilities (KEV) catalog and filters by them.
- Combines a baseline scan with a credentialed Windows scan without counting Windows twice.
- Exports CSV and a single-file dashboard with search, filters, sorting, pagination and finding details.
- Removes private addresses from the data before anything is published.
- Offers four dashboard themes: Light (default), Dark, Midnight and Graphite. The choice is remembered.
- Works on phones, tablets and desktops.

## How it works

```mermaid
flowchart LR
    A[Nessus REST API] --> B[nessus.py<br>collect]
    B --> C[parser.py<br>normalize and attribute]
    I[Private asset inventory] --> C
    C --> D[risk.py<br>score and sort]
    D --> E[Private CSV and HTML]
    D --> F[sanitize.py<br>remove private values]
    F --> G[data/public_findings.csv]
    G --> J[enrichment.py<br>add guidance and references]
    K[data/enrichment] --> J
    J --> H[docs/index.html<br>GitHub Pages]
```

| Module | Responsibility |
|---|---|
| `nessus.py` | Connects to Nessus and downloads scan and host data |
| `parser.py` | Converts raw results into one row per finding and host |
| `inventory.py` | Loads the private asset inventory |
| `risk.py` | Calculates the priority score and sorts findings |
| `sanitize.py` | Removes private values and blocks unsafe output |
| `enrichment.py` | Adds plugin guidance, references and CISA KEV dates by plugin ID |
| `report.py` | Renders the dashboard from Jinja2 templates |
| `pipeline.py` | Runs the workflow and the command line |
| `audit.py` | Checks every publishable file for private values |

## Risk prioritization

```text
Priority Score = Severity Score x Asset Criticality
```

| Severity | Score | | Asset criticality | Value |
|---|---:|---|---|---:|
| Critical | 4 | | High | 3 |
| High | 3 | | Medium | 2 |
| Medium | 2 | | Low | 1 |
| Low | 1 | | | |
| Informational | 0 | | | |

A Critical finding on a high-criticality asset scores 4 x 3 = 12. When scores tie, findings are ordered by CVSS, then VPR, then EPSS. Those three values come from Nessus and do not change the score. Neither does the KEV label.

## Guidance and known exploitation

`data/public_findings.csv` holds the scan results. Descriptions, remediation and links are kept apart from it in `data/enrichment/`, keyed by Nessus plugin ID:

- `plugin_guidance.json` holds the description and remediation for each plugin, worded for this project and based on the Tenable plugin record it names.
- `plugin_references.json` holds CVEs, vendor links and KEV dates collected from Tenable and CISA, with the retrieval date.

Text returned by the scan always takes precedence, and scores and severities are never changed. In the current dataset, 45 findings include at least one CVE from the KEV catalog.

## Lab results

The lab is three virtual machines on an isolated VMware network.

| Asset | Platform | Criticality | Findings | Source |
|---|---|---:|---:|---|
| m2-legacy | Linux (Ubuntu 8.04) | 3 | 109 | Baseline scan |
| win10-nova | Windows 10 | 2 | 226 | Credentialed scan |
| vple-web | Linux (Ubuntu 14.04) | 1 | 26 | Baseline scan |
| **Total** | | | **361** | |

| Critical | High | Medium | Low | Informational |
|---:|---:|---:|---:|---:|
| 31 | 71 | 27 | 11 | 221 |

The baseline scan found 5 records on the Windows machine. The credentialed scan, which can log in and inspect installed software, found 226. The consolidated dataset uses the credentialed results and drops those 5.

## Screenshots

**Finding Explorer**

![Finding Explorer filtered to Critical findings on win10-nova](docs/images/finding-explorer.png)

**Finding details**

![Finding details with scores, description, remediation and CVE references](docs/images/finding-details.png)

**Themes**

| Light (default) | Dark |
|---|---|
| ![Light theme](docs/images/dashboard.png) | ![Dark theme](docs/images/theme-dark.png) |
| **Midnight** | **Graphite** |
| ![Midnight theme](docs/images/theme-midnight.png) | ![Graphite theme](docs/images/theme-graphite.png) |

**On a phone**

<img src="docs/images/mobile.png" width="300" alt="Dashboard on a phone, with the six totals in a two-column grid">

**Source scans in Nessus** (cropped, with addresses replaced by asset aliases)

![Nessus baseline scan of three hosts](docs/images/nessus-baseline-scan.png)

![Nessus credentialed scan of the Windows host](docs/images/nessus-credentialed-scan.png)

Nessus counts every occurrence of a finding, so its totals are higher than the record counts above.

## Getting started

Overwatch is tested on Python 3.13 in GitHub Actions.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Rebuild the dashboard from the public data

This needs no Nessus access:

```powershell
python pipeline.py --rebuild-dashboard
```

### Check or refresh the guidance data

```powershell
# Show how many findings have guidance and where it comes from
python pipeline.py --check-enrichment

# Collect CVEs, links and KEV dates again (needs internet access)
python pipeline.py --refresh-enrichment
```

### Use your own Nessus scans

1. Copy `.env.example` to `.env` and add your Nessus API keys.
2. Copy `config/assets.example.json` to `config/assets.local.json` and list your hosts. `scan_outputs` maps Nessus scan names to output folders.
3. Run the pipeline:

```powershell
# Process one scan
python pipeline.py --scan "Overwatch - Lab Baseline"
python pipeline.py --scan "Overwatch - Windows 10 Credentialed"

# Combine the two saved scans into a private report
python pipeline.py --scan "Overwatch consolidated"

# Combine them and update the public dataset and dashboard
python pipeline.py --publish
```

Raw scans are saved to `Scans/` and private reports to `Outputs/`. Git ignores both.

## Testing

```powershell
pytest -q
```

The suite has 32 tests covering the Nessus client, parser, risk scoring, guidance data and report generation. GitHub Actions runs them on every push, then checks that the published dashboard matches the public dataset and that no publishable file contains private values. To run that last check yourself:

```powershell
python -m src.overwatch.audit
```

## Security and privacy

- API keys are read from `.env`, which Git ignores.
- Real addresses exist only in the ignored inventory, raw scans and private CSV reports.
- The address column is dropped before export. Unknown hostnames become generic names such as `asset-01`, and private addresses and user folder paths inside text are redacted.
- Publishing stops with an error if a private value is still present.
- The dashboard is static, loads nothing from other sites, escapes all scan text and only allows its own scripts to run.
- Example addresses in the code and tests use the range reserved for documentation (`192.0.2.0/24`).

## Limitations

- The score uses severity and a manually assigned criticality only. It ignores exposure, business impact, compensating controls and finding age.
- Findings come from Nessus as reported. Overwatch does not confirm exploitability, apply fixes or verify remediation.
- Guidance and KEV labels are matched by plugin and CVE. A KEV label means the flaw has been exploited somewhere, not on these machines. Check the vendor advisory before applying a fix.
- Plugins that are not in `data/enrichment/` keep only the text Nessus returns.
- Assets missing from the inventory get criticality 1, which can understate their importance.
- For Nessus on localhost, certificate checking is off by default because the scanner uses a self-signed certificate. For any other address it is on.
- The lab machines are vulnerable on purpose. Only scan systems you are authorized to test.

## Technology

Python, Requests, pandas, python-dotenv, Jinja2, Pytest, HTML, CSS, JavaScript, Tenable Nessus Essentials, VMware Workstation, GitHub Actions and GitHub Pages.

The dashboard embeds [IBM Plex Sans](https://github.com/IBM/plex), used under the [SIL Open Font License 1.1](src/overwatch/templates/fonts/OFL.txt).

The icons in the author menu come from [Lucide](https://lucide.dev) and [Tabler Icons](https://tabler.io/icons). Their licences are in [LICENSES.txt](src/overwatch/templates/icon/LICENSES.txt).

## About the name

**Over** is for looking across the whole environment, and **Watch** is for keeping track of the vulnerabilities in it.

## Author

**Dhruvesh Bawane**, IT Security Analyst

[GitHub](https://github.com/dhruveshbawane) | [LinkedIn](https://www.linkedin.com/in/dhruvesh-bawane) | [Portfolio](https://dhruveshbawane.vercel.app/)

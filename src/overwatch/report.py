import re
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from .enrichment import apply_enrichment, reference_details
from .sanitize import assert_public_safe, sanitize_findings


REPORT_DEFAULTS = {
    "Hostname": "Unknown",
    "Platform": "Unknown",
    "Plugin ID": "N/A",
    "Vulnerability": "Unknown",
    "Severity": "Info",
    "Severity Score": 0,
    "CVSS": "N/A",
    "CVSS Version": "N/A",
    "VPR": "N/A",
    "EPSS": "N/A",
    "Plugin Family": "N/A",
    "Description": "N/A",
    "Solution": "N/A",
    "CVEs": "N/A",
    "CWE": "N/A",
    "Port": "N/A",
    "Protocol": "N/A",
    "Exploit Available": "N/A",
    "Exploited By Malware": "N/A",
    "CISA Known Exploited": "N/A",
    "Exploit Maturity": "N/A",
    "Count": 0,
    "Asset Criticality": 1,
    "Priority Score": 0,
}


def _load_fonts(font_dir):
    """Return the dashboard fonts as base64, keyed by weight.

    Embedding them keeps the report a single offline file.
    """

    return {
        weight: b64encode(
            (font_dir / f"ibm-plex-sans-{weight}.woff2").read_bytes()
        ).decode("ascii")
        for weight in (400, 500, 600)
    }


def _load_icons(icon_dir):
    """Return the browser tab icons as base64."""

    return {
        "svg": b64encode(
            (icon_dir / "overwatch.svg").read_text(encoding="utf-8").encode()
        ).decode("ascii"),
        "png": b64encode(
            (icon_dir / "favicon-32.png").read_bytes()
        ).decode("ascii"),
    }


def _allow_own_scripts(html):
    """List the page's own scripts by hash in its security policy.

    The browser then refuses any other script, so text from a scan
    could not run even if it were ever inserted unescaped.
    """

    hashes = " ".join(
        "'sha256-" + b64encode(sha256(script.encode()).digest()).decode() + "'"
        for script in re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    )

    return html.replace("SCRIPT_HASHES", hashes, 1)


def _prepare_report_data(df):
    """
    Prepare the vulnerability DataFrame for Jinja2 report rendering.

    Adds a backward-compatible Hostname column when older datasets
    only contain a single Host column, and fills missing report
    fields with safe defaults.
    """

    report_data = df.copy()

    # ----------------------------------------------------------
    # Backward compatibility
    # ----------------------------------------------------------

    if "Host" in report_data.columns:

        if "Hostname" not in report_data.columns:
            report_data["Hostname"] = report_data["Host"]

        report_data = report_data.drop(columns="Host")

    # ----------------------------------------------------------
    # Ensure all report fields exist
    # ----------------------------------------------------------

    for column, default in REPORT_DEFAULTS.items():

        if column not in report_data.columns:
            report_data[column] = default

    # ----------------------------------------------------------
    # Clean missing values
    # ----------------------------------------------------------

    report_data = report_data.fillna("N/A")

    report_data = report_data.replace(
        {
            "nan": "N/A",
            "NaN": "N/A",
            "None": "N/A",
            "null": "N/A",
        }
    )

    # Nessus sometimes reports a knowledge base key here, such as
    # "DTLS/Supported". Only show values that are real port numbers.
    report_data["Port"] = report_data["Port"].map(
        lambda port: port if str(port).isdigit() else "N/A"
    )

    return report_data


def generate_report(
    df,
    output_path,
    public_aliases=None,
):
    """
    Generate the Overwatch HTML vulnerability management dashboard.

    Parameters
    ----------
    df : pandas.DataFrame
        Prioritized vulnerability findings.

    output_path : str or pathlib.Path
        Destination path for the generated HTML report.

    public_aliases : set of str, optional
        Hostnames allowed in the report. Any other hostname is
        replaced with a generic asset name.

    Returns
    -------
    pathlib.Path
        Path to the generated report.
    """

    # ----------------------------------------------------------
    # Paths
    # ----------------------------------------------------------

    output_path = Path(output_path)

    template_dir = (
        Path(__file__).resolve().parent
        / "templates"
    )

    # ----------------------------------------------------------
    # Prepare Jinja environment
    # ----------------------------------------------------------

    environment = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=True,
    )

    template = environment.get_template(
        "dashboard.html"
    )

    # ----------------------------------------------------------
    # Prepare report data
    # ----------------------------------------------------------

    report_data = sanitize_findings(
        _prepare_report_data(apply_enrichment(df)),
        public_aliases=public_aliases,
    )

    # ----------------------------------------------------------
    # Severity summary
    # ----------------------------------------------------------

    severity_order = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info",
    ]

    severity_counts = {
        severity: int(
            (
                report_data["Severity"]
                == severity
            ).sum()
        )
        for severity in severity_order
    }

    # ----------------------------------------------------------
    # Asset summary
    # ----------------------------------------------------------

    asset_summary_df = (
        report_data
        .groupby(
            [
                "Hostname",
                "Platform",
                "Asset Criticality",
            ],
            dropna=False,
        )
        .size()
        .reset_index(
            name="Findings"
        )
    )

    asset_summary = (
        asset_summary_df
        .fillna("N/A")
        .to_dict(
            orient="records"
        )
    )

    # ----------------------------------------------------------
    # Complete finding dataset, with links and known-exploited CVEs
    #
    # Used by the interactive Finding Explorer. The findings are
    # already prioritized by the risk module, so the first 10
    # records are the highest-priority findings.
    # ----------------------------------------------------------

    all_findings = (
        report_data
        .to_dict(
            orient="records"
        )
    )

    for finding in all_findings:
        finding.update(reference_details(finding["Plugin ID"]))

    # ----------------------------------------------------------
    # Render HTML
    # ----------------------------------------------------------

    html = template.render(
        total_findings=len(
            report_data
        ),
        total_assets=len(
            asset_summary
        ),
        severity_counts=severity_counts,
        asset_summary=asset_summary,
        top_findings=all_findings[:10],
        known_exploited=sum(
            bool(finding["KEV"]) for finding in all_findings
        ),
        all_findings=all_findings,
        fonts=_load_fonts(template_dir / "fonts"),
        icons=_load_icons(template_dir / "icon"),
    )

    html = _allow_own_scripts(html)

    # ----------------------------------------------------------
    # Ensure output directory exists
    # ----------------------------------------------------------

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # ----------------------------------------------------------
    # Write report
    # ----------------------------------------------------------

    known_addresses = (
        set(df["IP Address"].dropna().astype(str))
        if "IP Address" in df.columns
        else set()
    )

    assert_public_safe(html, "Dashboard", known_addresses)

    output_path.write_text(
        html,
        encoding="utf-8",
        newline="\n",
    )

    return output_path

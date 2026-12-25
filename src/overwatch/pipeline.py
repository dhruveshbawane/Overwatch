import argparse
import json
import re
import sys
from pathlib import Path

import pandas as pd
import requests

from .enrichment import refresh_references, summarize_enrichment
from .inventory import PROJECT_ROOT, load_inventory
from .nessus import NessusClient
from .parser import parse_vulnerabilities
from .risk import prioritize_findings
from .report import generate_report
from .sanitize import assert_public_safe, sanitize_findings


# ----------------------------------------------------------------------
# Consolidated report configuration.
#
# The consolidated report uses:
#   - Linux assets from the baseline 3-host scan
#   - Windows findings from the credentialed Windows scan
#
# This avoids counting the Windows unauthenticated findings twice.
# ----------------------------------------------------------------------

CONSOLIDATED_SCAN_NAME = "Overwatch consolidated"

BASELINE_SCAN_PATH = Path(
    "Scans/baseline_3host.json"
)

WINDOWS_CREDENTIALED_SCAN_PATH = Path(
    "Scans/windows10_credentialed.json"
)

CONSOLIDATED_OUTPUT_DIRECTORY = Path(
    "Outputs/consolidated"
)

# Alias of the asset whose baseline findings are replaced by the
# credentialed scan.
CREDENTIALED_HOSTNAME = "win10-nova"


# ----------------------------------------------------------------------
# Public files. Both are sanitized and safe to commit.
# ----------------------------------------------------------------------

PUBLIC_DATA_PATH = PROJECT_ROOT / "data" / "public_findings.csv"

DASHBOARD_PATH = PROJECT_ROOT / "docs" / "index.html"


def _public_aliases(assets):
    """Return the hostnames that may appear in public output."""

    return {
        asset["hostname"]
        for asset in assets.values()
    }


def _slugify_scan_name(scan_name, scan_outputs=None):
    """Convert a scan name into a safe filesystem-friendly name."""

    if scan_outputs and scan_name in scan_outputs:
        return scan_outputs[scan_name]

    slug = scan_name.lower()

    slug = re.sub(
        r"[^a-z0-9]+",
        "_",
        slug,
    )

    slug = slug.strip("_")

    return slug or "scan"


def _load_saved_scan_dataframe(
    scan_path,
    asset_inventory=None,
):
    """
    Load a saved Nessus JSON file and parse it into a DataFrame.

    When an asset inventory is supplied, use it to resolve
    lab-specific hostnames from IP addresses.
    """

    scan_path = Path(
        scan_path
    )

    if not scan_path.exists():
        raise FileNotFoundError(
            f"Saved scan file not found: {scan_path}"
        )

    with scan_path.open(
        "r",
        encoding="utf-8",
    ) as file:
        scan_results = json.load(
            file
        )

    return parse_vulnerabilities(
        scan_results,
        asset_inventory=asset_inventory,
    )


def _add_inventory_fields(df, assets):
    """
    Add platform information and apply asset-specific priority
    criticality to a vulnerability DataFrame.
    """

    df = df.copy()

    platform_inventory = {
        ip: asset["platform"]
        for ip, asset in assets.items()
    }

    asset_criticality = {
        ip: asset["criticality"]
        for ip, asset in assets.items()
    }

    df["Platform"] = (
        df["IP Address"]
        .map(platform_inventory)
        .fillna("Unknown")
    )

    df = prioritize_findings(
        df,
        asset_criticality=asset_criticality,
    )

    return df


def _build_consolidated_dataframe(assets):
    """
    Build the Overwatch consolidated dataset.

    Source selection:
        - Keep non-Windows findings from the 3-host baseline.
        - Replace baseline Windows findings with the credentialed
          Windows dataset.

    Returns
    -------
    pandas.DataFrame
        Consolidated and prioritized vulnerability findings.
    """

    hostname_inventory = {
        ip: asset["hostname"]
        for ip, asset in assets.items()
    }

    print(
        "\n[+] Loading baseline dataset..."
    )

    baseline_df = _load_saved_scan_dataframe(
        BASELINE_SCAN_PATH,
        asset_inventory=hostname_inventory,
    )

    print(
        "[+] Baseline records loaded: "
        f"{len(baseline_df)}"
    )

    print(
        "\n[+] Loading credentialed Windows dataset..."
    )

    windows_df = _load_saved_scan_dataframe(
        WINDOWS_CREDENTIALED_SCAN_PATH,
        asset_inventory=hostname_inventory,
    )

    print(
        "[+] Credentialed Windows records loaded: "
        f"{len(windows_df)}"
    )

    # Keep only the Linux assets from the baseline scan.
    baseline_linux = baseline_df[
        baseline_df["Hostname"]
        != CREDENTIALED_HOSTNAME
    ].copy()

    # Use credentialed Windows results instead of the
    # unauthenticated Windows findings from the baseline.
    consolidated_df = pd.concat(
        [
            baseline_linux,
            windows_df,
        ],
        ignore_index=True,
    )

    consolidated_df = _add_inventory_fields(
        consolidated_df,
        assets,
    )

    print(
        "\n[+] Consolidated dataset built"
    )

    print(
        "[+] Linux baseline findings kept: "
        f"{len(baseline_linux)}"
    )

    print(
        "[+] Credentialed Windows findings used: "
        f"{len(windows_df)}"
    )

    print(
        "[+] Consolidated findings: "
        f"{len(consolidated_df)}"
    )

    return consolidated_df


def _run_consolidated_pipeline():
    """
    Generate the main Overwatch dashboard from previously saved
    baseline and credentialed scan datasets.

    This mode does not contact Nessus. It consumes the saved
    datasets produced by the normal scan workflows.
    """

    output_directory = (
        CONSOLIDATED_OUTPUT_DIRECTORY
    )

    output_path = (
        output_directory
        / "prioritized_findings.csv"
    )

    report_path = (
        output_directory
        / "vulnerability_report.html"
    )

    print("=" * 70)

    print(
        "Overwatch - Consolidated Vulnerability Management Report"
    )

    print("=" * 70)

    print(
        "\n[+] Dataset       : consolidated"
    )

    print(
        "[+] Baseline      : "
        f"{BASELINE_SCAN_PATH}"
    )

    print(
        "[+] Windows scan  : "
        f"{WINDOWS_CREDENTIALED_SCAN_PATH}"
    )

    # --------------------------------------------------------------
    # Validate required source datasets.
    # --------------------------------------------------------------

    missing_sources = [
        path
        for path in [
            BASELINE_SCAN_PATH,
            WINDOWS_CREDENTIALED_SCAN_PATH,
        ]
        if not path.exists()
    ]

    if missing_sources:
        missing_text = ", ".join(
            str(path)
            for path in missing_sources
        )

        raise FileNotFoundError(
            "Required saved scan dataset(s) missing: "
            f"{missing_text}. "
            "Run the baseline and credentialed scan "
            "pipelines first."
        )

    # --------------------------------------------------------------
    # Build consolidated findings.
    # --------------------------------------------------------------

    assets = load_inventory()["assets"]

    df = _build_consolidated_dataframe(assets)

    # --------------------------------------------------------------
    # Save prioritized CSV.
    # --------------------------------------------------------------

    output_directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    df.to_csv(
        output_path,
        index=False,
    )

    print(
        "\n[+] Consolidated CSV saved: "
        f"{output_path}"
    )

    # --------------------------------------------------------------
    # Generate the main consolidated dashboard.
    # --------------------------------------------------------------

    generate_report(
        df,
        report_path,
        public_aliases=_public_aliases(assets),
    )

    print(
        "[+] Consolidated HTML report saved: "
        f"{report_path}"
    )

    # --------------------------------------------------------------
    # Vulnerability summary.
    # --------------------------------------------------------------

    print(
        "\n" + "=" * 70
    )

    print(
        "CONSOLIDATED VULNERABILITY SUMMARY"
    )

    print(
        "=" * 70
    )

    summary = (
        df["Severity"]
        .value_counts()
    )

    for severity in [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info",
    ]:
        print(
            f"{severity:<10}: "
            f"{summary.get(severity, 0)}"
        )

    # --------------------------------------------------------------
    # Host summary.
    # --------------------------------------------------------------

    print(
        "\n" + "=" * 70
    )

    print(
        "CONSOLIDATED HOST SUMMARY"
    )

    print(
        "=" * 70
    )

    host_summary = (
        df.groupby(
            [
                "Hostname",
                "IP Address",
                "Platform",
                "Asset Criticality",
            ]
        )
        .size()
        .reset_index(
            name="Findings"
        )
    )

    print(
        host_summary.to_string(
            index=False
        )
    )

    print(
        "\n" + "=" * 70
    )

    print(
        "Overwatch consolidated report completed successfully."
    )

    print(
        "=" * 70
    )


def run_pipeline(scan_name=None):
    """Execute the complete Overwatch pipeline."""

    # --------------------------------------------------------------
    # Consolidated report is a local aggregation workflow.
    # It does not require a live Nessus API call.
    # --------------------------------------------------------------

    if scan_name == CONSOLIDATED_SCAN_NAME:
        _run_consolidated_pipeline()
        return

    print("=" * 70)

    print(
        "Overwatch - Nessus Vulnerability Management Pipeline"
    )

    print("=" * 70)

    inventory = load_inventory()

    assets = inventory["assets"]

    client = NessusClient()

    # ------------------------------------------------------------------
    # Optional command-line scan override.
    #
    # Without --scan, the value from NESSUS_SCAN_NAME in .env is used.
    # ------------------------------------------------------------------

    if scan_name:
        client.scan_name = scan_name

    output_name = _slugify_scan_name(
        client.scan_name,
        inventory["scan_outputs"],
    )

    raw_path = (
        Path("Scans")
        / f"{output_name}.json"
    )

    output_directory = (
        Path("Outputs")
        / output_name
    )

    output_path = (
        output_directory
        / "prioritized_findings.csv"
    )

    report_path = (
        output_directory
        / "vulnerability_report.html"
    )

    print(
        "\n[+] Configuration loaded"
    )

    print(
        f"[+] Nessus URL : {client.base_url}"
    )

    print(
        f"[+] Scan       : {client.scan_name}"
    )

    print(
        f"[+] Dataset    : {output_name}"
    )

    print(
        "\n[+] Connecting to Nessus..."
    )

    scans = client.get_scans()

    print(
        "[+] Nessus API connection successful"
    )

    print(
        f"[+] Available scans: {len(scans)}"
    )

    # ------------------------------------------------------------------
    # Locate the requested scan.
    # ------------------------------------------------------------------

    scan = client.find_scan()

    scan_id = scan["id"]

    print(
        f"[+] Scan found : {scan['name']}"
    )

    print(
        f"[+] Scan ID    : {scan_id}"
    )

    print(
        "[+] Status     : "
        f"{scan.get('status', 'unknown')}"
    )

    # ------------------------------------------------------------------
    # Download scan-level data.
    # ------------------------------------------------------------------

    print(
        "\n[+] Downloading scan results..."
    )

    scan_results = client.download_scan(
        scan_id
    )

    print(
        "[+] Scan results downloaded"
    )

    # ------------------------------------------------------------------
    # Build host-specific vulnerability dataset.
    #
    # The scan-level vulnerability list can contain aggregate records.
    # We therefore retrieve vulnerability records separately for every
    # host to preserve correct host attribution.
    # ------------------------------------------------------------------

    host_vulnerabilities = []

    hosts = scan_results.get(
        "hosts",
        []
    )

    print(
        "[+] Hosts discovered in scan: "
        f"{len(hosts)}"
    )

    for host in hosts:

        host_id = host.get(
            "host_id"
        )

        hostname = host.get(
            "hostname",
            "Unknown"
        )

        if host_id is None:

            print(
                "[!] Skipping host without "
                f"host_id: {hostname}"
            )

            continue

        print(
            "[+] Downloading host details: "
            f"{hostname} (ID {host_id})"
        )

        host_details = client.get_host_details(
            scan_id,
            host_id
        )

        vulnerabilities = host_details.get(
            "vulnerabilities",
            []
        )

        print(
            "    |- Vulnerability records: "
            f"{len(vulnerabilities)}"
        )

        for vulnerability in vulnerabilities:

            vulnerability = vulnerability.copy()

            # Preserve the Nessus host association.
            vulnerability["host_id"] = (
                host_id
            )

            host_vulnerabilities.append(
                vulnerability
            )

    # Replace the aggregate vulnerability list
    # with host-specific records.
    scan_results["vulnerabilities"] = (
        host_vulnerabilities
    )

    print(
        "[+] Host-specific vulnerability "
        f"records: {len(host_vulnerabilities)}"
    )

    # ------------------------------------------------------------------
    # Save the local raw scan data.
    # ------------------------------------------------------------------

    client.save_raw_scan(
        scan_results,
        raw_path
    )

    print(
        "[+] Raw JSON saved: "
        f"{raw_path}"
    )

    # ------------------------------------------------------------------
    # Build inventory mappings.
    # ------------------------------------------------------------------

    hostname_inventory = {
        ip: asset["hostname"]
        for ip, asset in assets.items()
    }

    platform_inventory = {
        ip: asset["platform"]
        for ip, asset in assets.items()
    }

    asset_criticality = {
        ip: asset["criticality"]
        for ip, asset in assets.items()
    }

    # ------------------------------------------------------------------
    # Parse and normalize vulnerability data.
    # ------------------------------------------------------------------

    df = parse_vulnerabilities(
        scan_results,
        asset_inventory=hostname_inventory
    )

    # Add platform information from the lab inventory.
    df["Platform"] = (
        df["IP Address"]
        .map(platform_inventory)
        .fillna("Unknown")
    )

    print(
        "[+] API vulnerability records: "
        f"{len(df)}"
    )

    # ------------------------------------------------------------------
    # Calculate priority using asset-specific criticality.
    # ------------------------------------------------------------------

    df = prioritize_findings(
        df,
        asset_criticality=asset_criticality
    )

    # ------------------------------------------------------------------
    # Save prioritized CSV.
    # ------------------------------------------------------------------

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(
        output_path,
        index=False
    )

    print(
        "[+] Prioritized CSV saved: "
        f"{output_path}"
    )

    # ------------------------------------------------------------------
    # Generate HTML report.
    # ------------------------------------------------------------------

    generate_report(
        df,
        report_path,
        public_aliases=_public_aliases(assets),
    )

    print(
        "[+] HTML report saved: "
        f"{report_path}"
    )

    # ------------------------------------------------------------------
    # Vulnerability summary.
    # ------------------------------------------------------------------

    print(
        "\n" + "=" * 70
    )

    print(
        "VULNERABILITY SUMMARY"
    )

    print(
        "=" * 70
    )

    summary = (
        df["Severity"]
        .value_counts()
    )

    for severity in [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info",
    ]:

        print(
            f"{severity:<10}: "
            f"{summary.get(severity, 0)}"
        )

    # ------------------------------------------------------------------
    # Host summary.
    # ------------------------------------------------------------------

    print(
        "\n" + "=" * 70
    )

    print(
        "HOST SUMMARY"
    )

    print(
        "=" * 70
    )

    host_summary = (
        df.groupby(
            [
                "Hostname",
                "IP Address",
                "Platform",
                "Asset Criticality",
            ]
        )
        .size()
        .reset_index(
            name="Findings"
        )
    )

    print(
        host_summary.to_string(
            index=False
        )
    )

    # ------------------------------------------------------------------
    # Top priority findings.
    # ------------------------------------------------------------------

    print(
        "\n" + "=" * 70
    )

    print(
        "TOP PRIORITY FINDINGS"
    )

    print(
        "=" * 70
    )

    top_findings = df[
        [
            "Hostname",
            "IP Address",
            "Platform",
            "Severity",
            "CVSS",
            "VPR",
            "EPSS",
            "Vulnerability",
            "Asset Criticality",
            "Priority Score",
        ]
    ].head(10)

    print(
        top_findings.to_string(
            index=False
        )
    )

    print(
        "\n" + "=" * 70
    )

    print(
        "Overwatch pipeline completed successfully."
    )

    print(
        "=" * 70
    )


def _load_public_findings():
    """Load the committed public dataset."""

    return pd.read_csv(
        PUBLIC_DATA_PATH,
        dtype={"CVEs": str, "CWE": str, "Port": str},
    )


def refresh_enrichment():
    """Collect plugin references from Tenable and CISA again."""

    try:
        count = refresh_references(
            _load_public_findings()["Plugin ID"].astype(str)
        )
    except requests.RequestException as error:
        sys.exit(
            "[!] Tenable or CISA request failed, nothing was changed: "
            f"{type(error).__name__}"
        )

    print(f"[+] References collected for {count} plugins")


def check_enrichment():
    """Print where the text of the public findings comes from."""

    print(json.dumps(summarize_enrichment(_load_public_findings()), indent=2))


def rebuild_dashboard():
    """Render docs/index.html from the committed public dataset."""

    df = _load_public_findings()

    generate_report(df, DASHBOARD_PATH)

    print(f"[+] Dashboard built from {len(df)} public findings")

    return DASHBOARD_PATH


def publish():
    """Write the sanitized dataset and the public dashboard."""

    _run_consolidated_pipeline()

    assets = load_inventory()["assets"]

    private_df = pd.read_csv(
        CONSOLIDATED_OUTPUT_DIRECTORY / "prioritized_findings.csv",
        dtype={"CVEs": str, "CWE": str, "Port": str},
    )

    public_csv = sanitize_findings(
        private_df,
        public_aliases=_public_aliases(assets),
    ).to_csv(index=False, lineterminator="\n")

    assert_public_safe(public_csv, "Public dataset", set(assets))

    PUBLIC_DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_DATA_PATH.write_text(
        public_csv, encoding="utf-8", newline="\n"
    )

    rebuild_dashboard()


def parse_arguments():
    """Parse command-line options."""

    parser = argparse.ArgumentParser(
        description=(
            "Run the Overwatch Nessus "
            "vulnerability management pipeline."
        )
    )

    parser.add_argument(
        "--scan",
        dest="scan_name",
        help=(
            "Nessus scan name to process. "
            "Use 'Overwatch consolidated' to "
            "build the main dashboard from the "
            "saved baseline and credentialed "
            "datasets. If omitted, "
            "NESSUS_SCAN_NAME from .env is used."
        ),
    )

    parser.add_argument(
        "--publish",
        action="store_true",
        help=(
            "Build the consolidated dataset, then write the "
            "sanitized public CSV and docs/index.html."
        ),
    )

    parser.add_argument(
        "--rebuild-dashboard",
        action="store_true",
        help=(
            "Rebuild docs/index.html from the sanitized public "
            "CSV. Needs no Nessus access or private files."
        ),
    )

    parser.add_argument(
        "--refresh-enrichment",
        action="store_true",
        help=(
            "Collect CVEs, links and CISA known-exploited dates for "
            "the public findings again. Needs internet access."
        ),
    )

    parser.add_argument(
        "--check-enrichment",
        action="store_true",
        help="Show how many findings have guidance and its origin.",
    )

    return parser.parse_args()


def main():
    """Command-line entry point."""

    args = parse_arguments()

    try:
        if args.publish:
            publish()
        elif args.rebuild_dashboard:
            rebuild_dashboard()

        elif args.refresh_enrichment:
            refresh_enrichment()

        elif args.check_enrichment:
            check_enrichment()
        else:
            run_pipeline(
                scan_name=args.scan_name
            )

    except requests.RequestException as error:
        # The error type is enough; its text can include server details.
        sys.exit(f"[!] Nessus request failed: {type(error).__name__}")

    except (FileNotFoundError, RuntimeError, ValueError) as error:
        sys.exit(f"[!] {error}")


if __name__ == "__main__":
    main()

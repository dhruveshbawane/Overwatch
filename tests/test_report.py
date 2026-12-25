import re
from pathlib import Path

import pandas as pd

from src.overwatch.report import generate_report


def test_generate_report(tmp_path):
    df = pd.DataFrame([
        {
            "Host": "192.0.2.10",
            "Plugin ID": 123,
            "Vulnerability": "Test Critical Vulnerability",
            "Severity": "Critical",
            "Severity Score": 4,
            "CVSS": 10.0,
            "CVSS Version": "CVSS",
            "VPR": 8.0,
            "EPSS": 0.9,
            "Plugin Family": "Test",
            "Count": 1,
            "Asset Criticality": 3,
            "Priority Score": 12,
        },
        {
            "Host": "192.0.2.10",
            "Plugin ID": 456,
            "Vulnerability": "Test High Vulnerability",
            "Severity": "High",
            "Severity Score": 3,
            "CVSS": 7.5,
            "CVSS Version": "CVSS",
            "VPR": 5.0,
            "EPSS": 0.5,
            "Plugin Family": "Test",
            "Count": 1,
            "Asset Criticality": 3,
            "Priority Score": 9,
        },
    ])

    output_file = tmp_path / "report.html"

    result = generate_report(
        df,
        output_file
    )

    assert result == output_file
    assert output_file.exists()

    html = output_file.read_text(
        encoding="utf-8"
    )

    assert "Overwatch" in html
    assert "Vulnerability Management Dashboard" in html
    assert "Built by Dhruvesh Bawane" in html
    assert "192.0.2.10" not in html

    # Only the page's own scripts may run.
    assert "script-src 'sha256-" in html
    assert "Total Findings" in html
    assert "2" in html
    assert "Test Critical Vulnerability" in html
    assert "Test High Vulnerability" in html
    assert "10.0" in html
    assert "7.5" in html


def test_report_contains_severity_counts(tmp_path):
    df = pd.DataFrame([
        {
            "Severity": "Critical",
            "CVSS": 10.0,
            "VPR": 8.0,
            "EPSS": 0.9,
            "Vulnerability": "Critical Finding",
            "Priority Score": 12,
        },
        {
            "Severity": "Critical",
            "CVSS": 9.8,
            "VPR": 7.9,
            "EPSS": 0.8,
            "Vulnerability": "Another Critical Finding",
            "Priority Score": 12,
        },
        {
            "Severity": "High",
            "CVSS": 7.5,
            "VPR": 5.0,
            "EPSS": 0.5,
            "Vulnerability": "High Finding",
            "Priority Score": 9,
        },
    ])

    output_file = tmp_path / "report.html"

    generate_report(
        df,
        output_file
    )

    html = output_file.read_text(
        encoding="utf-8"
    )

    assert 'Critical' in html
    assert 'High' in html
    assert 'Medium' in html
    assert 'Low' in html
    assert 'Info' in html


def test_published_dashboard_has_no_liquid_markers():
    # The root index.html includes this file through Jekyll, which would
    # interpret these markers and change the published page.
    dashboard = Path("docs/index.html").read_text(encoding="utf-8")

    assert "{{" not in dashboard
    assert "{%" not in dashboard


def test_author_menu_links_to_profiles():
    page = Path("docs/index.html").read_text(encoding="utf-8")
    menu = page[page.index('id="contactMenu"'):].split("</div>")[0]

    assert re.findall(r'href="([^"]+)"', menu) == [
        "https://dhruveshbawane.vercel.app/",
        "https://github.com/dhruveshbawane",
        "https://www.linkedin.com/in/dhruvesh-bawane/",
    ]
    assert menu.count('target="_blank" rel="noopener noreferrer"') == 3
    assert "social-dock" not in page

    # The credit is the heading of the menu and appears nowhere else.
    assert ">Built by Dhruvesh Bawane</p>" in menu
    assert page.count("Built by Dhruvesh Bawane") == 1

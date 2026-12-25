import json

import pandas as pd
import pytest
import requests

from src.overwatch import enrichment
from src.overwatch.enrichment import (
    GUIDANCE_PATH,
    REFERENCES_PATH,
    apply_enrichment,
    is_empty,
    reference_details,
)
from src.overwatch.pipeline import PUBLIC_DATA_PATH


def _public_findings():
    return pd.read_csv(
        PUBLIC_DATA_PATH,
        dtype={"CVEs": str, "CWE": str, "Port": str},
    )


def test_every_public_finding_has_description_and_remediation():
    enriched = apply_enrichment(_public_findings())

    assert len(enriched) == 361
    assert not enriched["Description"].map(is_empty).any()
    assert not enriched["Solution"].map(is_empty).any()


def test_scan_text_and_scores_are_never_replaced():
    findings = _public_findings()
    enriched = apply_enrichment(findings)

    filled = ["Description", "Solution", "CVEs", "CISA Known Exploited"]

    for column in filled:
        from_scan = ~findings[column].map(is_empty)
        assert (
            enriched.loc[from_scan, column] == findings.loc[from_scan, column]
        ).all()

    untouched = [name for name in findings if name not in filled]
    pd.testing.assert_frame_equal(enriched[untouched], findings[untouched])


def test_unknown_plugin_stays_empty():
    findings = pd.DataFrame([{"Plugin ID": 1, "Description": None}])

    enriched = apply_enrichment(findings)

    assert is_empty(enriched.loc[0, "Description"])
    assert reference_details(1) == {"References": [], "KEV": []}


def test_descriptions_are_specific_and_traceable():
    plugins = json.loads(GUIDANCE_PATH.read_text(encoding="utf-8"))["plugins"]
    descriptions = [entry["description"] for entry in plugins.values()]

    assert len(set(descriptions)) == len(descriptions)

    for plugin_id, entry in plugins.items():
        assert entry["action"] in {"fix", "review", "none"}
        assert entry["basis"].endswith(plugin_id)


def test_known_exploited_entries_match_the_plugin_cves():
    plugins = json.loads(REFERENCES_PATH.read_text(encoding="utf-8"))["plugins"]
    findings = _public_findings()

    for record in plugins.values():
        assert {entry["cve"] for entry in record["kev"]} <= set(record["cves"])

    exploited = findings["Plugin ID"].map(
        lambda plugin_id: bool(reference_details(plugin_id)["KEV"])
    )

    # Every date Nessus reported is confirmed by the CISA catalog.
    assert exploited[findings["CISA Known Exploited"].notna()].all()
    assert exploited.sum() == 45


def _answer_with(monkeypatch, statuses):
    """Make requests.get return the given status codes in order."""

    calls = []

    def fake_get(url, timeout):
        response = requests.Response()
        response.status_code = statuses[len(calls)]
        calls.append(url)
        return response

    monkeypatch.setattr(enrichment.requests, "get", fake_get)
    monkeypatch.setattr(enrichment.time, "sleep", lambda seconds: None)

    return calls


def test_temporary_server_error_is_retried(monkeypatch):
    calls = _answer_with(monkeypatch, [502, 200])

    assert enrichment._get("https://example.com").status_code == 200
    assert len(calls) == 2


def test_refused_or_lasting_errors_are_reported(monkeypatch):
    calls = _answer_with(monkeypatch, [403])

    with pytest.raises(requests.HTTPError):
        enrichment._get("https://example.com")

    assert len(calls) == 1

    calls = _answer_with(monkeypatch, [502] * enrichment.MAX_ATTEMPTS)

    with pytest.raises(requests.HTTPError):
        enrichment._get("https://example.com")

    assert len(calls) == enrichment.MAX_ATTEMPTS

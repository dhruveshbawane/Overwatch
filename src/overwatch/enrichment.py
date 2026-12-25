"""Add plugin guidance and references to findings.

Reads two files in data/enrichment, both keyed by plugin ID:

- plugin_guidance.json    descriptions and remediation, with the record
                          each one is based on
- plugin_references.json  CVEs, links and CISA dates, collected from the
                          sources named in the file

The scan data is never changed. Text that Nessus did return is kept, and
scores and severities are not touched.
"""

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from functools import lru_cache

import requests

from .inventory import PROJECT_ROOT


ENRICHMENT_DIR = PROJECT_ROOT / "data" / "enrichment"
GUIDANCE_PATH = ENRICHMENT_DIR / "plugin_guidance.json"
REFERENCES_PATH = ENRICHMENT_DIR / "plugin_references.json"

PLUGIN_URL = "https://www.tenable.com/plugins/nessus/{}"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

MAX_VENDOR_LINKS = 3
MAX_ATTEMPTS = 4
EMPTY_VALUES = {"", "nan", "none", "null", "n/a"}


def is_empty(value):
    """True when a scan field holds no information."""

    return str(value).strip().lower() in EMPTY_VALUES


@lru_cache(maxsize=1)
def load_enrichment():
    """Return guidance and references, both keyed by plugin ID."""

    guidance = json.loads(GUIDANCE_PATH.read_text(encoding="utf-8"))
    references = json.loads(REFERENCES_PATH.read_text(encoding="utf-8"))

    return guidance["plugins"], references["plugins"]


def apply_enrichment(df):
    """Return a copy of the findings with empty text fields filled in."""

    if "Plugin ID" not in df.columns:
        return df

    guidance, references = load_enrichment()

    enriched = df.copy()
    plugin_ids = enriched["Plugin ID"].astype(str)

    def first_due_date(plugin_id):
        entries = references.get(plugin_id, {}).get("kev", [])
        return min((entry["due"] for entry in entries), default="")

    sources = {
        "Description": lambda i: guidance.get(i, {}).get("description", ""),
        "Solution": lambda i: guidance.get(i, {}).get("remediation", ""),
        "CVEs": lambda i: ", ".join(references.get(i, {}).get("cves", [])),
        "CISA Known Exploited": first_due_date,
    }

    for column, lookup in sources.items():
        current = (
            enriched[column].astype(object)
            if column in enriched.columns
            else [None] * len(enriched)
        )
        enriched[column] = [
            (lookup(plugin_id) or value) if is_empty(value) else value
            for plugin_id, value in zip(plugin_ids, current)
        ]

    return enriched


def reference_details(plugin_id):
    """Return the links and known-exploited CVEs of one plugin."""

    record = load_enrichment()[1].get(str(plugin_id), {})

    return {
        "References": record.get("links", []),
        "KEV": record.get("kev", []),
    }


def summarize_enrichment(df):
    """Count where the text of each finding comes from."""

    guidance, references = load_enrichment()
    enriched = apply_enrichment(df)
    plugin_ids = df["Plugin ID"].astype(str)

    def count(column, wanted):
        return sum(is_empty(value) == wanted for value in df[column])

    def missing(column):
        return sorted(
            {
                plugin_id
                for plugin_id, value in zip(plugin_ids, enriched[column])
                if is_empty(value)
            }
        )

    actions = [
        guidance.get(plugin_id, {}).get("action", "from scan")
        for plugin_id in plugin_ids
    ]

    return {
        "findings": len(df),
        "distinct plugins": plugin_ids.nunique(),
        "descriptions kept from the scan": count("Description", False),
        "descriptions added": count("Description", True)
        - sum(map(is_empty, enriched["Description"])),
        "remediation kept from the scan": count("Solution", False),
        "remediation added": count("Solution", True)
        - sum(map(is_empty, enriched["Solution"])),
        "guidance type": {
            action: actions.count(action) for action in sorted(set(actions))
        },
        "known-exploited findings": sum(
            bool(references.get(plugin_id, {}).get("kev"))
            for plugin_id in plugin_ids
        ),
        "plugins without a description": missing("Description"),
        "plugins without remediation": missing("Solution"),
    }


# ----------------------------------------------------------------------
# Collecting references. Only needed when plugins are added or updated.
# ----------------------------------------------------------------------


def _get(url):
    """Fetch a page, trying again after a temporary server error."""

    for attempt in range(1, MAX_ATTEMPTS + 1):
        response = requests.get(url, timeout=30)

        if response.status_code < 500 or attempt == MAX_ATTEMPTS:
            break

        time.sleep(2 * attempt)

    response.raise_for_status()
    return response


def _fetch_plugin(plugin_id):
    """Read the public Tenable record of one plugin."""

    page = _get(PLUGIN_URL.format(plugin_id)).text
    data = re.search(r'__NEXT_DATA__"[^>]*>(.*?)</script>', page, re.DOTALL)

    if not data:
        raise RuntimeError(f"No plugin record found for {plugin_id}")

    return json.loads(data[1])["props"]["pageProps"]["plugin"]


def _link_works(url):
    """False only when the page is gone. Some sites refuse automated checks."""

    try:
        response = requests.get(url, timeout=15, stream=True)
        response.close()
    except requests.RequestException:
        return False

    return response.status_code not in {404, 410}


def _vendor_links(plugin):
    """Return advisory links, without Tenable's shortened addresses."""

    links = [
        link
        for link in plugin.get("see_also") or []
        if link.startswith("http") and "nessus.org/u?" not in link
    ]

    working = []

    for link in dict.fromkeys(links):
        if len(working) == MAX_VENDOR_LINKS:
            break
        if _link_works(link):
            working.append(link)

    return working


def refresh_references(plugin_ids):
    """Rebuild plugin_references.json from Tenable and CISA."""

    catalog = _get(KEV_URL).json()
    known_exploited = {
        entry["cveID"]: entry for entry in catalog["vulnerabilities"]
    }

    def collect(plugin_id):
        plugin = _fetch_plugin(plugin_id)
        cves = sorted(plugin.get("cves") or [])

        return plugin_id, {
            "name": plugin["script_name"],
            "plugin_updated": (plugin["plugin_modification_date"] or "")[:10],
            "cves": cves,
            "kev": [
                {
                    "cve": cve,
                    "name": known_exploited[cve]["vulnerabilityName"].strip(),
                    "added": known_exploited[cve]["dateAdded"],
                    "due": known_exploited[cve]["dueDate"],
                }
                for cve in cves
                if cve in known_exploited
            ],
            "links": [PLUGIN_URL.format(plugin_id), *_vendor_links(plugin)],
        }

    with ThreadPoolExecutor(max_workers=6) as pool:
        plugins = dict(pool.map(collect, sorted(set(plugin_ids), key=int)))

    content = {
        "sources": {
            "plugins": "https://www.tenable.com/plugins",
            "known_exploited": KEV_URL,
            "known_exploited_catalog_version": catalog["catalogVersion"],
            "retrieved": date.today().isoformat(),
        },
        "plugins": plugins,
    }

    REFERENCES_PATH.write_text(
        json.dumps(content, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    return len(plugins)

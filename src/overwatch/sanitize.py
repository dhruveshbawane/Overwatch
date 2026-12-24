"""Turn private findings into a dataset that is safe to publish.

Addresses are removed from the data itself, before any HTML or CSV is
written, so nothing depends on the dashboard hiding a column.
"""

import ipaddress
import re


# Reserved for documentation (RFC 5737), so safe in examples and tests.
DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

IPV4_PATTERN = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)")

OTHER_PRIVATE_PATTERNS = [
    # MAC address
    re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b"),
    # Private and link-local IPv6 address
    re.compile(
        r"(?<![\w:])[fF](?:[eE][89abAB]|[cdCD][0-9a-fA-F])[0-9a-fA-F]"
        r":[0-9a-fA-F:]+"
    ),
    # Windows, Linux and macOS user profile paths
    re.compile(r"\b[A-Za-z]:\\+Users\\+[^\\\s\"'<>]+"),
    re.compile(r"(?<![\w/.])/(?:home|Users)/[^/\s\"'<>]+"),
]

REDACTED = "[redacted]"


def _is_ip_address(value):
    try:
        ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False

    return True


def _is_private_ipv4(value):
    """True for internal addresses, ignoring loopback and examples."""

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False

    # Dotted quads starting with 0 are version numbers, not hosts.
    if address.is_loopback or value.startswith("0"):
        return False

    if any(address in network for network in DOCUMENTATION_NETWORKS):
        return False

    return address.is_private


def find_private_values(text, known_addresses=()):
    """Return the private values found in a block of text."""

    found = {
        match
        for match in IPV4_PATTERN.findall(text)
        if _is_private_ipv4(match) or match in known_addresses
    }

    for pattern in OTHER_PRIVATE_PATTERNS:
        found.update(pattern.findall(text))

    return sorted(found)


def assert_public_safe(text, label, known_addresses=()):
    """Refuse to continue when text still contains private values."""

    found = find_private_values(text, known_addresses)

    if found:
        # Report the count only, so the values do not reach CI logs.
        raise ValueError(
            f"{label} contains {len(found)} private value(s) "
            "and was not written."
        )


def sanitize_findings(df, public_aliases=None):
    """Return a copy of the findings without infrastructure details.

    - The IP Address column is dropped.
    - Hostnames that are addresses, or that are missing from
      ``public_aliases`` when it is given, become asset-01, asset-02...
    - Private values inside text fields are redacted.

    Scores, severities and all other fields are left untouched.
    """

    public = df.copy()

    known_addresses = set()

    if "IP Address" in public.columns:
        known_addresses = {
            str(value)
            for value in public["IP Address"].dropna()
            if _is_ip_address(value)
        }
        public = public.drop(columns="IP Address")

    if "Hostname" in public.columns:
        unsafe_names = sorted(
            {
                name
                for name in public["Hostname"].dropna().astype(str)
                if _is_ip_address(name)
                or (
                    public_aliases is not None
                    and name not in public_aliases
                )
            }
        )
        replacements = {
            name: f"asset-{number:02d}"
            for number, name in enumerate(unsafe_names, start=1)
        }
        public["Hostname"] = public["Hostname"].map(
            lambda name: replacements.get(str(name), name)
        )

    def redact(value):
        if not isinstance(value, str):
            return value

        for private_value in find_private_values(value, known_addresses):
            value = value.replace(private_value, REDACTED)

        return value

    for column in public.columns:
        if public[column].map(lambda v: isinstance(v, str)).any():
            public[column] = public[column].map(redact)

    return public

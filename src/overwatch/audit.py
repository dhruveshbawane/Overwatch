"""Check every publishable file for private values.

Run with ``python -m src.overwatch.audit``. Exits with status 1 when
something is found. Used by the GitHub Actions workflow.
"""

import re
import subprocess
import sys
from pathlib import Path

from .inventory import PROJECT_ROOT
from .sanitize import find_private_values


# These must never be tracked, even by "git add --force".
FORBIDDEN_PATHS = re.compile(
    r"(^|/)(\.env|\.venv|Scans|Outputs|__pycache__|\.vscode)(/|$)"
    r"|assets\.local\.json$"
)

# Nessus access and secret keys are 64 hexadecimal characters.
API_KEY_PATTERN = re.compile(r"\b[0-9a-fA-F]{64}\b")

# PDF files store details such as the author as hexadecimal text that
# starts with FEFF. A short name can be as long as an API key.
PDF_TEXT_PATTERN = re.compile(r"<FEFF[0-9A-F]*>", re.IGNORECASE)


def publishable_files():
    """List files that are tracked, or would be added by "git add"."""

    output = subprocess.run(
        ["git", "ls-files", "-z", "-co", "--exclude-standard"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8")

    return sorted({name for name in output.split("\0") if name})


def audit():
    """Return a list of problems, without repeating the private values."""

    problems = []

    for name in publishable_files():
        path = Path(PROJECT_ROOT) / name

        if not path.is_file():
            continue

        if FORBIDDEN_PATHS.search(name):
            problems.append(f"{name}: private file must not be published")

        # latin-1 maps every byte, so image metadata is searched too.
        text = path.read_bytes().decode("latin-1")

        # Compressed data can look like an address by chance, so images,
        # fonts and PDF files need a manual check before publishing.
        if path.suffix.lower() not in {".png", ".jpg", ".jpeg", ".woff2", ".pdf"}:
            count = len(find_private_values(text))

            if count:
                problems.append(f"{name}: {count} private value(s)")

        if path.suffix.lower() == ".pdf":
            text = PDF_TEXT_PATTERN.sub("", text)

        if API_KEY_PATTERN.search(text):
            problems.append(f"{name}: possible API key")

    return problems


if __name__ == "__main__":
    found = audit()

    for problem in found:
        print(f"[!] {problem}")

    if found:
        sys.exit(1)

    print(f"[+] {len(publishable_files())} files checked, no private values found.")

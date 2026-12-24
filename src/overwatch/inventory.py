"""Load the private lab inventory.

The inventory maps real scan addresses to public aliases, so it is kept in
an untracked file. ``config/assets.example.json`` documents the format.
"""

import json
import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_INVENTORY_PATH = PROJECT_ROOT / "config" / "assets.local.json"


def load_inventory(path=None):
    """Return the inventory as {"assets": {...}, "scan_outputs": {...}}."""

    path = Path(
        path
        or os.getenv("OVERWATCH_INVENTORY")
        or DEFAULT_INVENTORY_PATH
    )

    if not path.exists():
        raise FileNotFoundError(
            f"Asset inventory not found: {path}. "
            "Copy config/assets.example.json to "
            "config/assets.local.json and add your own hosts."
        )

    with path.open("r", encoding="utf-8") as file:
        inventory = json.load(file)

    return {
        "assets": inventory.get("assets", {}),
        "scan_outputs": inventory.get("scan_outputs", {}),
    }

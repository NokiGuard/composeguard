"""The version is written in several places; they must agree."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from composeguard import __version__

ROOT = Path(__file__).parent.parent


def test_versions_agree() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__

    # Only pinned URLs and the installer default; prose may mention other versions.
    pinned = re.compile(r"(?:composeguard/|composeguard\.git@|VERSION:-)v(\d+\.\d+\.\d+)")
    for name in ("scripts/install.sh", "README.md"):
        found = pinned.findall((ROOT / name).read_text(encoding="utf-8"))
        assert found, name
        assert set(found) == {__version__}, name

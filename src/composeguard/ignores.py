"""Accepted findings, from --ignore and from a .composeguard.yml file."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from composeguard.analyzer import read_yaml
from composeguard.models import Finding
from composeguard.rules import RULES

# Only ever looked for in the current directory. The folder of the file being
# checked may come from somebody else, who could use it to hide their findings.
CONFIG_NAME = ".composeguard.yml"

_RULE_ID = re.compile(r"CG\d{3}")
_ENTRY_KEYS = {"rule", "service", "file", "reason"}


@dataclass(frozen=True, slots=True)
class Ignore:
    rule_id: str
    service: str | None = None  # None: every service
    file: Path | None = None  # None: every file; otherwise a resolved path

    def matches(self, finding: Finding, path: Path | None) -> bool:
        """`path` is the resolved path of the file, or None for standard input."""
        return (
            self.rule_id == finding.rule_id
            and self.service in (None, finding.service)
            and self.file in (None, path)
        )


def parse_ignores(value: str) -> list[Ignore]:
    """Parse `CG###[:SERVICE]`, comma-separated. Rule ids are case-insensitive."""
    out: list[Ignore] = []
    bad: list[str] = []
    for part in value.split(","):
        if not part.strip():
            continue
        rule_id, colon, service = part.strip().partition(":")
        rule_id = rule_id.upper()
        if not _RULE_ID.fullmatch(rule_id):
            bad.append(rule_id)
        elif colon and not service:
            raise ValueError(f"missing service name after '{rule_id}:'")
        else:
            out.append(Ignore(rule_id, service or None))
    if bad:
        raise ValueError(f"invalid rule id(s): {', '.join(sorted(bad))} (expected CG###)")
    return out


def load_config(path: Path) -> list[Ignore]:
    """Read a config file. Raises OSError or ValueError if anything is wrong with it."""
    data = read_yaml(path)
    unknown = [key for key in data if key != "ignore"]
    if unknown:
        raise ValueError(f"unknown setting {str(unknown[0])!r} (expected 'ignore')")
    entries = data.get("ignore")
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise ValueError("'ignore' must be a list.")
    return [_parse_entry(entry, index, path.parent) for index, entry in enumerate(entries, 1)]


def _parse_entry(entry: object, index: int, folder: Path) -> Ignore:
    where = f"ignore entry {index}"
    if not isinstance(entry, dict):
        raise ValueError(f"{where} must have 'rule' and 'reason'.")
    unknown = [key for key in entry if key not in _ENTRY_KEYS]
    if unknown:
        # A misspelled 'service' would otherwise ignore the rule everywhere.
        raise ValueError(f"{where}: unknown key {str(unknown[0])!r}")
    for key, value in entry.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{where}: '{key}' must be text.")
    for key in ("rule", "reason"):
        if key not in entry:
            raise ValueError(f"{where}: '{key}' is missing.")
    rule_id = entry["rule"].strip().upper()
    if rule_id not in RULES:
        raise ValueError(f"{where}: no rule called {rule_id!r}")
    file = entry.get("file")
    return Ignore(rule_id, entry.get("service"), (folder / file).resolve() if file else None)

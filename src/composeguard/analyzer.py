from __future__ import annotations

from pathlib import Path
from typing import Any

from composeguard.checks import ALL_CHECKS, ALL_PROJECT_CHECKS
from composeguard.loader import load_compose

# Finding/Severity are re-exported for backwards compatibility: `analyzer` was
# the original home of the whole engine, and cli.py / tests / external callers
# import these from here. __all__ marks them exported for mypy strict
# (no_implicit_reexport) and for CodeQL's unused-import analysis alike.
from composeguard.models import Analysis, Finding, Severity

__all__ = ["MAX_FILE_BYTES", "Analysis", "Finding", "Severity", "analyze", "analyze_file"]

MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MiB hard cap on input size


# --- file loading -----------------------------------------------------------


def _read_compose(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError("not a file, or does not exist")
    # Bounded read rather than trusting stat(): the file may be growing.
    with path.open("rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"File too large (limit {MAX_FILE_BYTES} bytes).")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"File is not valid UTF-8 ({exc.reason}).") from exc
    return load_compose(text)


def _services(data: dict[str, Any]) -> dict[Any, dict[str, Any]]:
    """Return the services, or raise: a file with nothing to check isn't clean."""
    if "services" not in data:
        if data.get("include"):
            raise ValueError(
                "Only 'include:' found, which is not followed; analyze the included files directly."
            )
        raise ValueError("No 'services:' section found, so nothing was checked.")
    services = data["services"]
    if not isinstance(services, dict):
        raise ValueError("'services' must be a mapping of service names.")
    if not services:
        raise ValueError("'services' is empty, so nothing was checked.")
    for name, svc in services.items():
        if not isinstance(svc, dict):
            raise ValueError(f"Service {str(name)!r} must be a mapping.")
    return services


# --- orchestration ----------------------------------------------------------

# Not applied to pre_start steps. A step inherits whatever it doesn't declare,
# so a missing setting on the step says nothing; and running a short-lived
# init step as root (to chown a volume) is what the feature is for.
_SKIPPED_FOR_STEPS = frozenset({"CG006", "CG007", "CG008", "CG011", "CG050"})


def _unchecked_references(data: dict[str, Any]) -> list[str]:
    """Describe config pulled in from other files, which we don't open."""
    notes = []
    if data.get("include"):
        notes.append("'include:' is not followed; analyze the included files separately")
    external = [
        str(name)
        for name, svc in data["services"].items()
        if isinstance(svc.get("extends"), dict) and "file" in svc["extends"]
    ]
    if external:
        notes.append(
            "'extends:' from another file is not followed, so findings may be incomplete for: "
            + ", ".join(external)
        )
    return notes


def analyze_file(path: Path) -> list[Finding]:
    """Like analyze(), but returns only the findings."""
    return analyze(path).findings


def analyze(path: Path) -> Analysis:
    """Analyze a docker-compose file. No network, no shell.

    Raises OSError or ValueError when the file can't be read or has no services.
    """
    data = _read_compose(path)
    findings: list[Finding] = []
    for name, svc in _services(data).items():
        findings.extend(_check_service(str(name), svc))
        findings.extend(_check_pre_start(str(name), svc))
    for check in ALL_PROJECT_CHECKS:
        findings.extend(check(data))
    return Analysis(findings, _unchecked_references(data))


def _check_service(name: str, svc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    for check in ALL_CHECKS:
        out.extend(check(name, svc))
    return out


def _check_pre_start(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Check init containers, which accept the same settings as a service."""
    steps = svc.get("pre_start")
    if not isinstance(steps, list):
        return []
    return [
        finding
        for index, step in enumerate(steps)
        if isinstance(step, dict)
        for finding in _check_service(f"{name}.pre_start[{index}]", step)
        if finding.rule_id not in _SKIPPED_FOR_STEPS
    ]

from __future__ import annotations

from pathlib import Path
from typing import Any, BinaryIO

from composeguard.checks import ALL_CHECKS, ALL_PROJECT_CHECKS
from composeguard.checks._values import iter_workloads
from composeguard.loader import load_compose

# Finding/Severity are re-exported for backwards compatibility: `analyzer` was
# the original home of the whole engine, and cli.py / tests / external callers
# import these from here. __all__ marks them exported for mypy strict
# (no_implicit_reexport) and for CodeQL's unused-import analysis alike.
from composeguard.models import Analysis, Finding, Severity

__all__ = [
    "MAX_FILE_BYTES",
    "Analysis",
    "Finding",
    "Severity",
    "analyze",
    "analyze_file",
    "analyze_stream",
    "read_yaml",
]

MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MiB hard cap on input size


# --- file loading -----------------------------------------------------------


def read_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError("not a file, or does not exist")
    with path.open("rb") as fh:
        return _read_stream(fh)


def _read_stream(stream: BinaryIO) -> dict[str, Any]:
    # Bounded read rather than trusting stat(): the file may be growing.
    raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"File too large (limit {MAX_FILE_BYTES} bytes).")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"File is not valid UTF-8 ({exc.reason}).") from exc
    return load_compose(text)


def _has_compose_jobs(data: dict[str, Any]) -> bool:
    """True if `jobs:` is Compose's. CI workflows have a `jobs:` section too,
    but only Compose jobs have (and must have) `triggers`."""
    jobs = data.get("jobs")
    return isinstance(jobs, dict) and any(
        isinstance(job, dict) and "triggers" in job for job in jobs.values()
    )


def _require_workloads(data: dict[str, Any]) -> None:
    """Raise if there is nothing to check: such a file isn't clean."""
    if "services" not in data and not _has_compose_jobs(data):
        if data.get("include"):
            raise ValueError(
                "Only 'include:' found, which is not followed; analyze the included files directly."
            )
        raise ValueError("No 'services:' section found, so nothing was checked.")
    for section, kind in (("services", "Service"), ("jobs", "Job")):
        if section not in data:
            continue
        entries = data[section]
        if not isinstance(entries, dict):
            raise ValueError(f"'{section}' must be a mapping of names.")
        for name, definition in entries.items():
            if not isinstance(definition, dict):
                raise ValueError(f"{kind} {str(name)!r} must be a mapping.")
    if not data.get("services") and not data.get("jobs"):
        raise ValueError("'services' is empty, so nothing was checked.")


# --- orchestration ----------------------------------------------------------

# Not applied to pre_start steps. A step inherits whatever it doesn't declare,
# so a missing setting on the step says nothing; and running a short-lived
# init step as root (to chown a volume) is what the feature is for.
_SKIPPED_FOR_STEPS = frozenset({"CG006", "CG007", "CG008", "CG011", "CG050"})
# A provider service has no container, so there is nothing to harden.
_SKIPPED_FOR_PROVIDERS = frozenset({"CG006", "CG007", "CG050"})


def _unchecked_references(data: dict[str, Any]) -> list[str]:
    """Describe config pulled in from other files, which we don't open."""
    notes = []
    if data.get("include"):
        notes.append("'include:' is not followed; analyze the included files separately")
    external = [
        name
        for name, svc in iter_workloads(data)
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
    return _analyze_data(read_yaml(path))


def analyze_stream(stream: BinaryIO) -> Analysis:
    """Like analyze(), for a file that is already open, such as standard input."""
    return _analyze_data(_read_stream(stream))


def _analyze_data(data: dict[str, Any]) -> Analysis:
    findings: list[Finding] = []
    _require_workloads(data)
    for name, svc in iter_workloads(data):
        findings.extend(_check_service(name, svc))
        findings.extend(_check_pre_start(name, svc))
    for check in ALL_PROJECT_CHECKS:
        findings.extend(check(data))
    return Analysis(findings, _unchecked_references(data))


def _check_service(name: str, svc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    for check in ALL_CHECKS:
        out.extend(check(name, svc))
    if "provider" in svc:
        out = [f for f in out if f.rule_id not in _SKIPPED_FOR_PROVIDERS]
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

"""Resource limits / availability checks (CG050-CG059)."""

from __future__ import annotations

from typing import Any

from composeguard.checks._values import is_true, scalar_str
from composeguard.models import CheckFn, Finding, Severity

# --- CG050: resource limits -------------------------------------------------


def _is_limit(value: object) -> bool:
    """A limit of zero (0, "0", "0m", "0.0") means unlimited."""
    text = scalar_str(value)
    return text is not None and any(digit in text for digit in "123456789")


def _check_resource_limits(name: str, svc: dict[str, Any]) -> list[Finding]:
    if any(_is_limit(svc.get(key)) for key in ("mem_limit", "cpus", "cpu_quota")):
        return []
    deploy = svc.get("deploy")
    if isinstance(deploy, dict):
        resources = deploy.get("resources")
        if isinstance(resources, dict):
            limits = resources.get("limits")
            if isinstance(limits, dict) and any(
                _is_limit(limits.get(k)) for k in ("memory", "cpus")
            ):
                return []
    return [
        Finding(
            "CG050",
            Severity.LOW,
            "no memory or CPU limit set (one runaway container can OOM the host)",
            name,
        )
    ]


# --- CG051: OOM killer disabled ----------------------------------------------


def _check_oom_kill_disable(name: str, svc: dict[str, Any]) -> list[Finding]:
    if is_true(svc.get("oom_kill_disable")):
        return [
            Finding(
                "CG051",
                Severity.LOW,
                "oom_kill_disable: true lets a leaking container stall the host under OOM",
                name,
            )
        ]
    return []


# --- CG052: logging disabled ---------------------------------------------------


def _check_logging_disabled(name: str, svc: dict[str, Any]) -> list[Finding]:
    logging = svc.get("logging")
    if isinstance(logging, dict) and logging.get("driver") == "none":
        return [
            Finding(
                "CG052",
                Severity.LOW,
                "logging driver 'none' discards all container logs (no audit trail)",
                name,
            )
        ]
    return []


CHECKS: tuple[CheckFn, ...] = (
    _check_resource_limits,
    _check_oom_kill_disable,
    _check_logging_disabled,
)

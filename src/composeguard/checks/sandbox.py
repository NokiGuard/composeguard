"""MAC / sandbox bypass checks (CG060-CG069)."""

from __future__ import annotations

from typing import Any

from composeguard.models import CheckFn, Finding, Severity

# --- CG060: AppArmor / seccomp disabled -------------------------------------


def _check_security_opt_unconfined(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag security_opt values that switch off AppArmor, seccomp or path masking."""
    opts = svc.get("security_opt") or []
    if not isinstance(opts, list):
        return []
    out: list[Finding] = []
    for o in opts:
        if not isinstance(o, str):
            continue
        # Compose accepts both 'key=value' and 'key:value'. Normalize.
        normalized = o.strip().replace("=", ":").lower()
        if normalized == "apparmor:unconfined":
            out.append(
                Finding("CG060", Severity.HIGH, f"security_opt disables AppArmor ({o!r})", name)
            )
        elif normalized == "seccomp:unconfined":
            out.append(
                Finding(
                    "CG060",
                    Severity.HIGH,
                    f"security_opt disables the seccomp filter ({o!r})",
                    name,
                )
            )
        elif normalized == "systempaths:unconfined":
            out.append(
                Finding(
                    "CG060",
                    Severity.HIGH,
                    f"security_opt unmasks sensitive /proc and /sys paths ({o!r})",
                    name,
                )
            )
    return out


# --- CG061: SELinux label confinement disabled -------------------------------


def _check_selinux_disabled(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag label:disable, and spc_t: SELinux's unconfined container type."""
    opts = svc.get("security_opt") or []
    if not isinstance(opts, list):
        return []
    out: list[Finding] = []
    for o in opts:
        if not isinstance(o, str):
            continue
        normalized = o.strip().replace("=", ":").lower()
        if normalized in {"label:disable", "label:type:spc_t"}:
            out.append(
                Finding(
                    "CG061",
                    Severity.HIGH,
                    f"security_opt disables SELinux label confinement ({o!r})",
                    name,
                )
            )
    return out


CHECKS: tuple[CheckFn, ...] = (
    _check_security_opt_unconfined,
    _check_selinux_disabled,
)

"""Network exposure checks (CG040-CG049)."""

from __future__ import annotations

from typing import Any

from composeguard.checks._values import scalar_str
from composeguard.models import CheckFn, Finding, Severity

# Used in the CG040 port-binding check. Stored as a constant with a localized
# bandit suppression so the rest of the file stays clean.
_BIND_ALL_V4 = "0.0.0.0"  # nosec B104  # noqa: S104
_BIND_ALL = {_BIND_ALL_V4, "::"}  # IPv4 and IPv6 all-interfaces binds

# --- CG040: port binding ----------------------------------------------------


def _port_host_ip(port: object) -> str | None:
    """Return host_ip for a port spec, or None if unspecified (= 0.0.0.0)."""
    if isinstance(port, str):
        # rsplit so IPv6 hosts survive: ':::8080:80' -> '::', '[::1]:8080:80'
        # -> '[::1]'. The last two segments are always host-port:container-port.
        parts = port.rsplit(":", 2)
        if len(parts) == 3:
            return parts[0].strip("[]")
        return None
    if isinstance(port, dict):
        ip = port.get("host_ip")
        return ip.strip("[]") if isinstance(ip, str) else None
    return None


def _port_label(port: object) -> str:
    """Short display form of a port spec, built only from scalar fields."""
    if isinstance(port, str):
        return repr(port)
    if isinstance(port, dict):
        published = scalar_str(port.get("published")) or "?"
        target = scalar_str(port.get("target")) or "?"
        return f"{published}->{target}"
    return scalar_str(port) or "<unparsed>"


def _check_ports(name: str, svc: dict[str, Any]) -> list[Finding]:
    raw = svc.get("ports") or []
    if not isinstance(raw, list):
        return []
    if svc.get("network_mode") == "host":
        return []  # Docker discards published ports here; CG002 covers the exposure
    out: list[Finding] = []
    for p in raw:
        ip = _port_host_ip(p)
        if ip is None or ip in _BIND_ALL:
            advice = (
                "set 'host_ip: 127.0.0.1'" if isinstance(p, dict) else "use a '127.0.0.1:' prefix"
            )
            out.append(
                Finding(
                    "CG040",
                    Severity.MEDIUM,
                    f"port {_port_label(p)} published on all interfaces ({advice})",
                    name,
                )
            )
    return out


CHECKS: tuple[CheckFn, ...] = (_check_ports,)

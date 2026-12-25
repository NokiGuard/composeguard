"""Network exposure checks (CG040-CG049)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

from composeguard.checks._values import command_words, is_true, iter_env, scalar_str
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


# --- which container ports can other machines reach? --------------------------------


def _is_loopback(ip: str) -> bool:
    return ip.startswith("127.") or ip in {"::1", "localhost"}


def _target_range(port: object) -> tuple[int, int] | None:
    """Container port(s) of a port spec, as an inclusive range."""
    target = port.get("target") if isinstance(port, dict) else port
    text = scalar_str(target)
    if text is None or len(text) > 200:
        return None
    first, _, last = text.rsplit(":", 1)[-1].split("/", 1)[0].partition("-")
    if not (first.isascii() and first.isdigit() and len(first) <= 5):
        return None
    if not (last.isascii() and last.isdigit() and len(last) <= 5):
        last = first
    return int(first), int(last)


def _is_exposed(svc: dict[str, Any], container_port: int) -> bool:
    """True if the port is published beyond loopback, or the host network is used."""
    if svc.get("network_mode") == "host":
        return True
    ports = svc.get("ports")
    if not isinstance(ports, list):
        return False
    for port in ports:
        ip = _port_host_ip(port)
        span = _target_range(port)
        if (ip is None or not _is_loopback(ip)) and span and span[0] <= container_port <= span[1]:
            return True
    return False


def _is_set(value: str) -> bool:
    return value != ""


def _is_false(value: str) -> bool:
    return value.lower() == "false"


# --- CG041: authentication switched off --------------------------------------------

# Environment variable -> (test for "authentication is off", service port, note).
_NO_AUTH_ENV: dict[str, tuple[Callable[[str], bool], int, str]] = {
    "POSTGRES_HOST_AUTH_METHOD": (lambda v: v.lower() == "trust", 5432, ""),
    # Any non-empty value counts, as the images document.
    "MYSQL_ALLOW_EMPTY_PASSWORD": (_is_set, 3306, " (any value turns this on, even 'no')"),
    "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD": (_is_set, 3306, " (any value turns this on, even 'no')"),
    "xpack.security.enabled": (_is_false, 9200, ""),
    "TRAEFIK_API_INSECURE": (is_true, 8080, ""),
}


def _no_auth_settings(svc: dict[str, Any]) -> Iterator[tuple[str, int]]:
    """Yield (description, port of the unprotected service)."""
    for key, value in iter_env(svc.get("environment")):
        if key in _NO_AUTH_ENV and not value.startswith("$"):
            is_off, port, note = _NO_AUTH_ENV[key]
            if is_off(value.strip()):
                yield f"{key}={value.strip()}{note}", port
    words = [*command_words(svc.get("entrypoint")), *command_words(svc.get("command"))]
    for index, word in enumerate(words):
        lowered = word.lower()
        following = words[index + 1].lower() if index + 1 < len(words) else ""
        if lowered in {"--api.insecure", "--api.insecure=true"}:  # Traefik
            yield word, 8080
        elif lowered == "--auth=none" or (lowered == "--auth" and following == "none"):
            yield "--auth none", 8080  # code-server


def _check_auth_disabled(name: str, svc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    for setting, port in _no_auth_settings(svc):
        exposed = _is_exposed(svc, port)
        reach = f"and other machines can reach port {port}" if exposed else "on this service"
        out.append(
            Finding(
                "CG041",
                Severity.HIGH if exposed else Severity.MEDIUM,
                f"{setting} switches off authentication {reach}",
                name,
            )
        )
    return out


# --- CG042: Docker API over TCP ------------------------------------------------------

_DOCKER_API_PORT = 2375
_DOCKER_LISTEN = re.compile(rf"tcp://([0-9.]*|\[[0-9A-Fa-f:]*\]):{_DOCKER_API_PORT}")


def _listens_on_plain_tcp(svc: dict[str, Any]) -> bool:
    """True if a Docker daemon in this service is told to serve its API without TLS."""
    if any(k == "DOCKER_TLS_CERTDIR" and v == "" for k, v in _explicit_env(svc)):
        return True
    words = [*command_words(svc.get("entrypoint")), *command_words(svc.get("command"))]
    for index, word in enumerate(words):
        option, _, address = word.partition("=")
        if option not in {"-H", "--host"}:
            continue
        if not address and index + 1 < len(words):
            address = words[index + 1]
        # A listen address is an IP. A host name means a client connecting out.
        match = _DOCKER_LISTEN.fullmatch(address)
        if match is not None and not _is_loopback(match[1].strip("[]")):
            return True
    return False


def _explicit_env(svc: dict[str, Any]) -> list[tuple[str, str]]:
    """Environment without `KEY:` (null) entries, which pass the host's value through."""
    env = svc.get("environment")
    if isinstance(env, dict):
        env = {k: v for k, v in env.items() if v is not None}
    return list(iter_env(env))


def _check_docker_api(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag an exposed Docker API. Clients (DOCKER_HOST=tcp://proxy) are fine."""
    if _is_exposed(svc, _DOCKER_API_PORT) and svc.get("network_mode") != "host":
        image = svc.get("image")
        if isinstance(image, str) and "socket-proxy" in image:
            severity, risk = Severity.HIGH, "a filtered Docker API with no login"
        else:
            severity, risk = Severity.CRITICAL, "no login needed for root on that engine"
        message = f"Docker API port {_DOCKER_API_PORT} is reachable from other machines — {risk}"
        return [Finding("CG042", severity, message, name)]
    if _listens_on_plain_tcp(svc):
        return [
            Finding(
                "CG042",
                Severity.MEDIUM,
                "Docker API is served over TCP without TLS — any container on the same "
                "network controls that engine",
                name,
            )
        ]
    return []


CHECKS: tuple[CheckFn, ...] = (_check_ports, _check_auth_disabled, _check_docker_api)

"""Dangerous mounts and device passthrough (CG020-CG029)."""

from __future__ import annotations

import posixpath
import re
from typing import Any

from composeguard.checks._values import is_true, iter_workloads
from composeguard.models import CheckFn, Finding, ProjectCheckFn, Severity

# --- CG020: container-engine socket exposure ---------------------------------

# Engine control sockets, in normalized form (/var/run collapsed to /run —
# they are the same directory on modern systems). Access to any of these is
# root on the host via the engine API.
_ENGINE_SOCKETS = (
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
    "/run/crio/crio.sock",
    "/run/balena-engine.sock",
    "/run/balena.sock",
)

# Socket filenames matched anywhere, so rootless and per-user engines are
# caught too: /run/user/1000/docker.sock, ${XDG_RUNTIME_DIR}/podman/podman.sock,
# ~/.docker/run/docker.sock (Docker Desktop), /run/k3s/containerd/containerd.sock.
_ENGINE_SOCKET_NAMES = frozenset(posixpath.basename(s) for s in _ENGINE_SOCKETS)


def _clean_path(src: str) -> str:
    """Resolve '.', '..', duplicate and trailing slashes (lexically)."""
    norm = posixpath.normpath(src)
    # POSIX normpath keeps a leading '//' — the kernel doesn't care.
    return "/" + norm.lstrip("/") if norm.startswith("/") else norm


def _normalize_host_path(src: str) -> str:
    """_clean_path plus the /var/run -> /run alias."""
    norm = _clean_path(src)
    if norm == "/var/run" or norm.startswith("/var/run/"):
        norm = norm.removeprefix("/var")
    return norm


def _engine_socket_hit(src: str) -> str | None:
    """Return the exposed socket if src is a socket or a parent dir of one."""
    norm = _normalize_host_path(src)
    if posixpath.basename(norm) in _ENGINE_SOCKET_NAMES:
        return norm
    if not norm.startswith("/"):
        return None
    for sock in _ENGINE_SOCKETS:
        if norm == sock or sock.startswith(norm + "/"):
            return sock
    return None


# --- CG021: sensitive host paths ----------------------------------------------

# Sensitive host paths. Tuple is (rw_severity, ro_severity).
_SENSITIVE_PATHS: dict[str, tuple[Severity, Severity]] = {
    # Writable / is the whole host; even ro leaks every credential on it.
    "/": (Severity.CRITICAL, Severity.HIGH),
    # rw or ro of these can leak/clobber host identity files.
    "/etc": (Severity.HIGH, Severity.HIGH),
    "/root": (Severity.HIGH, Severity.HIGH),
    # All containers' writable layers, volumes, and secrets live here.
    "/var/lib/docker": (Severity.HIGH, Severity.HIGH),
    "/var/lib/containerd": (Severity.HIGH, Severity.HIGH),
    "/var/lib/containers": (Severity.HIGH, Severity.HIGH),
    "/var/lib/kubelet": (Severity.HIGH, Severity.HIGH),
    # Writable crontabs run as root on the host.
    "/var/spool/cron": (Severity.HIGH, Severity.LOW),
    # Host service control. ro doesn't stop messages on the D-Bus socket.
    "/run/systemd": (Severity.HIGH, Severity.MEDIUM),
    "/run/dbus": (Severity.MEDIUM, Severity.MEDIUM),
    # Kernel/system surfaces — rw is dangerous, ro is concerning.
    "/boot": (Severity.HIGH, Severity.MEDIUM),
    "/sys": (Severity.HIGH, Severity.MEDIUM),
    "/proc": (Severity.HIGH, Severity.MEDIUM),
    "/dev": (Severity.HIGH, Severity.MEDIUM),
    "/usr": (Severity.HIGH, Severity.MEDIUM),
    "/lib": (Severity.HIGH, Severity.MEDIUM),
    "/lib32": (Severity.HIGH, Severity.MEDIUM),
    "/lib64": (Severity.HIGH, Severity.MEDIUM),
    "/libx32": (Severity.HIGH, Severity.MEDIUM),
    "/sbin": (Severity.HIGH, Severity.MEDIUM),
    "/bin": (Severity.HIGH, Severity.MEDIUM),
    # User data — broad impact, lower per-mount risk.
    "/var": (Severity.MEDIUM, Severity.LOW),
    "/home": (Severity.MEDIUM, Severity.LOW),
}


# Longest prefix first, so '/etc/foo' matches '/etc' before '/'.
_SENSITIVE_PATHS_BY_LENGTH = sorted(_SENSITIVE_PATHS.items(), key=lambda kv: -len(kv[0]))

# World-readable, non-secret files that containers routinely mount read-only.
# Mounting them writable is still graded like the rest of /etc and /usr.
_BENIGN_READ_ONLY = ("/etc/localtime", "/etc/timezone", "/etc/ssl/certs", "/usr/share/zoneinfo")


# A whole home directory, written without its real path. (Subdirectories are
# where people keep app data, so ~/apps/x is left alone.)
_HOME_SHORTHAND = frozenset({"~", "$HOME", "${HOME}"})


# --- CG024: credential directories ---------------------------------------------

_HOME_DIR = re.compile(r"(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/]+|/Users/[^/]+)/(.+)")

# Paths inside a home directory that hold login credentials.
_CREDENTIAL_PATHS = (
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    ".config/gcloud",
    ".docker/config.json",
)


def _is_credential_mount(src: str, *, read_only: bool) -> bool:
    """True for a credential path in someone's home directory.

    Only home directories: an app's own /opt/app/.ssh is just its data.
    """
    match = _HOME_DIR.fullmatch(posixpath.normpath(src))
    if match is None:
        return False
    path = match[1]
    if path == ".docker":  # contains config.json
        return True
    if not any(_is_under(path, credential) for credential in _CREDENTIAL_PATHS):
        return False
    filename = posixpath.basename(path)
    public = filename == "known_hosts" or filename.endswith(".pub")
    return not (public or (filename == "authorized_keys" and read_only))


def _parse_volume(vol: object) -> tuple[str | None, str | None, str | None]:
    """Return (source, target, mode) for short or long compose volume forms."""
    if isinstance(vol, str):
        parts = vol.split(":")
        if len(parts) == 1:
            return None, parts[0], None  # anonymous volume: container path only
        return parts[0], parts[1], parts[2] if len(parts) >= 3 else None
    if isinstance(vol, dict):
        src = vol.get("source") if isinstance(vol.get("source"), str) else None
        tgt = vol.get("target") if isinstance(vol.get("target"), str) else None
        mode = "ro" if is_true(vol.get("read_only")) else "rw"
        return src, tgt, mode
    return None, None, None


def _is_read_only(mode: str | None) -> bool:
    # Short-form mode is a comma list: 'ro', 'ro,z', 'Z,ro', 'ro,rslave', …
    return mode is not None and not {"ro", "readonly"}.isdisjoint(mode.split(","))


def _is_under(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent + "/")


def _grade_host_mount(name: str, src: str, *, read_only: bool, via: str = "") -> Finding | None:
    """Grade a bind mount of host path `src`; `via` is appended to the message."""
    sock = _engine_socket_hit(src)
    if sock is not None:
        return Finding(
            "CG020",
            Severity.CRITICAL,
            f"mount of {src!r}{via} exposes the container engine socket ({sock}) — "
            "root on the host via the engine API; read-only does not help",
            name,
        )
    if _is_credential_mount(src, read_only=read_only):
        return Finding(
            "CG024",
            Severity.HIGH,
            f"mount of {src!r}{via} hands your login credentials to the container — "
            "read-only does not help (mount one single-purpose key instead)",
            name,
        )
    host_path = "/home" if src.rstrip("/") in _HOME_SHORTHAND else _clean_path(src)
    if not host_path.startswith("/"):
        return None  # named volume or relative path
    run_path = _normalize_host_path(host_path)  # so /var/run/dbus matches /run/dbus
    if read_only and any(_is_under(host_path, benign) for benign in _BENIGN_READ_ONLY):
        return None
    for sensitive_path, (rw_sev, ro_sev) in _SENSITIVE_PATHS_BY_LENGTH:
        if _is_under(host_path, sensitive_path) or _is_under(run_path, sensitive_path):
            qualifier = "read-only" if read_only else "writable"
            return Finding(
                "CG021",
                ro_sev if read_only else rw_sev,
                f"{qualifier} mount of sensitive host path {src!r}{via}",
                name,
            )
    return None


def _check_volumes(name: str, svc: dict[str, Any]) -> list[Finding]:
    raw = svc.get("volumes") or []
    if not isinstance(raw, list):
        return []
    out: list[Finding] = []
    for vol in raw:
        src, _tgt, mode = _parse_volume(vol)
        if not src:
            continue
        finding = _grade_host_mount(name, src, read_only=_is_read_only(mode))
        if finding is not None:
            out.append(finding)
    return out


# --- CG025: shared mount propagation -------------------------------------------


def _check_propagation(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag shared/rshared: mounts made in the container appear on the host."""
    raw = svc.get("volumes")
    if not isinstance(raw, list):
        return []
    out: list[Finding] = []
    for vol in raw:
        src, _tgt, mode = _parse_volume(vol)
        options = set(mode.split(",")) if mode else set()
        bind = vol.get("bind") if isinstance(vol, dict) else None
        if isinstance(bind, dict) and isinstance(bind.get("propagation"), str):
            options.add(bind["propagation"])
        if src and not options.isdisjoint({"shared", "rshared"}):
            out.append(
                Finding(
                    "CG025",
                    Severity.MEDIUM,
                    f"mount of {src!r} is shared, so mounts made in the container appear on "
                    "the host (use rslave if it only needs to see the host's)",
                    name,
                )
            )
    return out


def _check_api_socket(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag use_api_socket: Compose bind-mounts the engine socket for it."""
    if is_true(svc.get("use_api_socket")):
        return [
            Finding(
                "CG020",
                Severity.CRITICAL,
                "use_api_socket: true mounts the container engine socket and the host's "
                "registry credentials — root on the host via the engine API",
                name,
            )
        ]
    return []


def _bind_volumes(data: dict[str, Any]) -> dict[str, tuple[str, bool]]:
    """Named volumes that are really bind mounts: name -> (host path, read-only)."""
    volumes = data.get("volumes")
    if not isinstance(volumes, dict):
        return {}
    out: dict[str, tuple[str, bool]] = {}
    for vol_name, vol in volumes.items():
        opts = vol.get("driver_opts") if isinstance(vol, dict) else None
        if not isinstance(vol_name, str) or not isinstance(opts, dict):
            continue
        device, flags = opts.get("device"), opts.get("o")
        if not isinstance(device, str) or not isinstance(flags, str):
            continue
        flag_set = {f.strip() for f in flags.split(",")}
        if not flag_set.isdisjoint({"bind", "rbind"}):
            out[vol_name] = (device, "ro" in flag_set)
    return out


def _check_bind_volumes(data: dict[str, Any]) -> list[Finding]:
    """CG020/CG021 for host paths hidden behind a named volume's driver_opts."""
    binds = _bind_volumes(data)
    if not binds:
        return []
    out: list[Finding] = []
    for name, svc in iter_workloads(data):
        raw = svc.get("volumes")
        if not isinstance(raw, list):
            continue
        for vol in raw:
            src, _tgt, mode = _parse_volume(vol)
            if src not in binds:
                continue
            device, volume_ro = binds[src]
            finding = _grade_host_mount(
                name,
                device,
                read_only=volume_ro or _is_read_only(mode),
                via=f" (through named volume {src!r})",
            )
            if finding is not None:
                out.append(finding)
    return out


# --- CG022: device passthrough ----------------------------------------------

# Device prefixes graded by what access to them yields. Checked
# longest-prefix-first; unmatched /dev paths default to MEDIUM.
_DEVICE_SEVERITY: tuple[tuple[str, Severity, str], ...] = (
    # Raw disks / volume managers: read or rewrite the host filesystem.
    ("/dev/sd", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/hd", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/nvme", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/vd", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/xvd", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/mapper/", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/dm-", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/loop", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/md", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/mmcblk", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/disk/", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/sg", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/nbd", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/zd", Severity.HIGH, "raw disk access — host filesystem compromise"),
    ("/dev/bcache", Severity.HIGH, "raw disk access — host filesystem compromise"),
    # Kernel subsystem endpoints: real attack surface, not instant compromise.
    ("/dev/kvm", Severity.MEDIUM, "hypervisor interface exposure"),
    ("/dev/net/tun", Severity.MEDIUM, "network tunnel interface exposure"),
    ("/dev/fuse", Severity.MEDIUM, "userspace filesystem interface exposure"),
    # Common peripherals (GPU, sound, serial, camera, Zigbee/Z-Wave sticks,
    # Coral TPU, Pi GPIO): low risk, common in homelab media/IoT stacks.
    ("/dev/dri", Severity.LOW, "peripheral passthrough"),
    ("/dev/snd", Severity.LOW, "peripheral passthrough"),
    ("/dev/ttyUSB", Severity.LOW, "peripheral passthrough"),
    ("/dev/ttyACM", Severity.LOW, "peripheral passthrough"),
    ("/dev/video", Severity.LOW, "peripheral passthrough"),
    ("/dev/bus/usb", Severity.LOW, "peripheral passthrough"),
    ("/dev/usb", Severity.LOW, "peripheral passthrough"),
    ("/dev/input", Severity.LOW, "peripheral passthrough"),
    ("/dev/hidraw", Severity.LOW, "peripheral passthrough"),
    ("/dev/nvidia", Severity.LOW, "peripheral passthrough"),
    ("/dev/serial/", Severity.LOW, "peripheral passthrough"),
    ("/dev/ttyS", Severity.LOW, "peripheral passthrough"),
    ("/dev/ttyAMA", Severity.LOW, "peripheral passthrough"),
    ("/dev/gpiomem", Severity.LOW, "peripheral passthrough"),
    ("/dev/apex_", Severity.LOW, "peripheral passthrough"),
)

# Matched exactly: /dev/memory_bandwidth is not /dev/mem.
_CRITICAL_DEVICES = {
    # Docker walks a directory and passes through every device in it.
    "/dev": "every host device, including disks and memory",
    "/dev/mem": "raw host memory access",
    "/dev/kmem": "raw host memory access",
    "/dev/port": "raw I/O port access",
}

_DEVICE_DEFAULT = (Severity.MEDIUM, "kernel surface exposure")


def _grade_device(host_dev: str) -> tuple[Severity, str]:
    if host_dev in _CRITICAL_DEVICES:
        return Severity.CRITICAL, _CRITICAL_DEVICES[host_dev]
    for prefix, sev, why in sorted(_DEVICE_SEVERITY, key=lambda t: -len(t[0])):
        if host_dev.startswith(prefix):
            return sev, why
    return _DEVICE_DEFAULT


def _check_devices(name: str, svc: dict[str, Any]) -> list[Finding]:
    raw = svc.get("devices") or []
    if not isinstance(raw, list):
        return []
    out: list[Finding] = []
    for dev in raw:
        host_dev: str | None = None
        if isinstance(dev, str):
            host_dev = dev.split(":", 1)[0].strip() or None
        elif isinstance(dev, dict):
            src = dev.get("source")
            host_dev = src if isinstance(src, str) else None
        if host_dev and _is_under(_clean_path(host_dev), "/dev"):
            sev, why = _grade_device(_clean_path(host_dev))
            out.append(
                Finding(
                    "CG022",
                    sev,
                    f"host device {host_dev!r} passed into container — {why}",
                    name,
                )
            )
    return out


# --- CG023: device cgroup rules -----------------------------------------------


# Character devices 1:1, 1:2 and 1:4 are /dev/mem, /dev/kmem and /dev/port.
_MEMORY_DEVICE_NUMBERS = frozenset({"1:1", "1:2", "1:4", "1:*"})


def _grade_cgroup_rule(rule: str) -> tuple[Severity, str]:
    """Grade a '<type> <major>:<minor> <access>' rule."""
    fields = rule.split()
    kind = fields[0] if fields else ""
    numbers = fields[1] if len(fields) > 1 else ""
    access = fields[2] if len(fields) > 2 else ""
    if kind.startswith("a") or "*:*" in rule:
        return Severity.CRITICAL, "allows access to all host devices"
    if not {"r", "w"}.isdisjoint(access):
        if kind == "c" and numbers in _MEMORY_DEVICE_NUMBERS:
            return Severity.CRITICAL, "allows access to raw host memory"
        if kind == "b":
            return Severity.HIGH, "allows access to host disks"
    return Severity.MEDIUM, "widens device access beyond the default"


def _check_device_cgroup_rules(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag permissive device_cgroup_rules (e.g. 'a *:* rwm').

    With the default CAP_MKNOD, an all-devices rule lets the container mknod
    and open any host block device — equivalent to raw disk passthrough.
    """
    rules = svc.get("device_cgroup_rules") or []
    if not isinstance(rules, list):
        return []
    out: list[Finding] = []
    for rule in rules:
        if not isinstance(rule, str):
            continue
        sev, why = _grade_cgroup_rule(rule)
        out.append(Finding("CG023", sev, f"device_cgroup_rules {rule!r} {why}", name))
    return out


CHECKS: tuple[CheckFn, ...] = (
    _check_volumes,
    _check_propagation,
    _check_api_socket,
    _check_devices,
    _check_device_cgroup_rules,
)

PROJECT_CHECKS: tuple[ProjectCheckFn, ...] = (_check_bind_volumes,)

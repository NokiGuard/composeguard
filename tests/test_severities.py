"""Expected severities, written out rather than imported from the source tables.

If a test here fails, a grade changed: make sure that was intended, and update
the rule table in CLAUDE.md too.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from composeguard.analyzer import Finding, analyze_file
from tests.helpers import HARDENED_SERVICE, write_compose


def _graded(tmp_path: Path, snippet: str) -> set[tuple[str, str]]:
    findings: list[Finding] = analyze_file(write_compose(tmp_path, HARDENED_SERVICE + snippet))
    return {(f.rule_id, f.severity.value) for f in findings}


_CAPABILITIES = {
    "critical": "SYS_ADMIN ALL SYS_MODULE",
    "high": "NET_ADMIN SYS_PTRACE SYS_RAWIO SYS_BOOT MAC_ADMIN MAC_OVERRIDE DAC_READ_SEARCH BPF",
    "medium": "SYS_TIME AUDIT_CONTROL AUDIT_READ PERFMON CHECKPOINT_RESTORE",
    "low": "SYSLOG DAC_OVERRIDE AUDIT_WRITE SYS_CHROOT SETUID SETGID NET_RAW",
}


@pytest.mark.parametrize(
    ("cap", "severity"), [(c, sev) for sev, caps in _CAPABILITIES.items() for c in caps.split()]
)
def test_capability(tmp_path: Path, cap: str, severity: str) -> None:
    snippet = f"    cap_drop: [ALL]\n    cap_add: [{cap}]\n"
    assert _graded(tmp_path, snippet) == {("CG004", severity)}


@pytest.mark.parametrize(
    ("path", "writable", "read_only"),
    [
        ("/", "critical", "high"),
        *((p, "high", "high") for p in ("/etc", "/root", "/var/lib/docker")),
        *(
            (p, "high", "medium")
            for p in ["/boot", "/sys", "/proc", "/dev", "/usr", "/lib", "/lib64", "/sbin", "/bin"]
        ),
        *((f"/var/lib/{d}", "high", "high") for d in ("containerd", "containers", "kubelet")),
        ("/lib32", "high", "medium"),
        ("/libx32", "high", "medium"),
        ("/var/spool/cron", "high", "low"),
        ("/run/systemd", "high", "medium"),
        ("/run/dbus/system_bus_socket", "medium", "medium"),
        ("/var/run/dbus", "medium", "medium"),
        ("/var", "medium", "low"),
        ("~", "medium", "low"),
        ("${HOME}/", "medium", "low"),
        ("~/apps/x", None, None),
        ("/home", "medium", "low"),
        # Routine read-only mounts are fine; writable ones keep their grade.
        ("/etc/localtime", "high", None),
        ("/etc/timezone", "high", None),
        ("/etc/ssl/certs/ca.crt", "high", None),
        ("/usr/share/zoneinfo", "high", None),
        ("/etc/localtime.d", "high", "high"),
        ("/etc/ssl/private", "high", "high"),
        ("/srv/data", None, None),
    ],
)
def test_host_path(tmp_path: Path, path: str, writable: str | None, read_only: str | None) -> None:
    for mode, severity in (("rw", writable), ("ro", read_only)):
        expected = {("CG021", severity)} if severity else set()
        assert _graded(tmp_path, f"    volumes: ['{path}:/x:{mode}']\n") == expected, mode


@pytest.mark.parametrize(
    "socket",
    [
        "/run/docker.sock",
        "/run/containerd/containerd.sock",
        "/run/podman/podman.sock",
        "/run/crio/crio.sock",
        "/run/balena-engine.sock",
        "/run/balena.sock",
    ],
)
def test_engine_socket(tmp_path: Path, socket: str) -> None:
    assert _graded(tmp_path, f"    volumes: ['{socket}:/s:ro']\n") == {("CG020", "critical")}


_DEVICES = {
    "critical": "/dev /dev/ //dev /dev/mem /dev/kmem /dev/port",
    "high": "/dev/sda //dev/sda /dev/../dev/sda /dev/hda /dev/nvme0n1 /dev/vda /dev/xvda "
    "/dev/mapper/root /dev/dm-0 /dev/loop0 /dev/md0 /dev/mmcblk0 /dev/disk/by-id/x /dev/sg0 "
    "/dev/nbd0 /dev/zd0 /dev/bcache0",
    "medium": "/dev/kvm /dev/net/tun /dev/fuse /dev/other /dev/memory_bandwidth",
    "low": "/dev/dri /dev/snd /dev/ttyUSB0 /dev/ttyACM0 /dev/video0 /dev/bus/usb /dev/usb/lp0 "
    "/dev/input /dev/hidraw0 /dev/nvidia0 /dev/serial/by-id/x /dev/ttyS0 /dev/ttyAMA0 "
    "/dev/gpiomem /dev/apex_0",
}


@pytest.mark.parametrize(
    ("device", "severity"), [(d, sev) for sev, devs in _DEVICES.items() for d in devs.split()]
)
def test_device(tmp_path: Path, device: str, severity: str) -> None:
    assert _graded(tmp_path, f"    devices: ['{device}:/dev/x']\n") == {("CG022", severity)}


@pytest.mark.parametrize(
    "value",
    [
        *(f"gh{kind}_abcdefghijklmnopqrstuv" for kind in "pousr"),
        "github_pat_abcdefghijklmnopqrstuv",
        "ASIAIOSFODNN7EXAMPLE",
        "sk-abcdefghij0123456789abcdefghij01",
        "sk-proj-abcdefghijklmnopqrstuv",
        *(f"xox{kind}-1" for kind in "abeposr"),
        "glpat-abcdefghijklmnopqrst",
    ],
)
def test_token_shape(tmp_path: Path, value: str) -> None:
    assert _graded(tmp_path, f"    environment: ['X={value}']\n") == {("CG031", "high")}


@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        ("    privileged: true\n", ("CG001", "critical")),
        ("    network_mode: host\n", ("CG002", "high")),
        ("    pid: host\n", ("CG003", "high")),
        ("    ipc: host\n", ("CG005", "high")),
        ("    user: root\n", ("CG008", "high")),
        ("    userns_mode: host\n", ("CG009", "high")),
        ("    cap_add: [CHOWN]\n", ("CG011", "low")),
        ("    environment: {DB_PASSWORD: hunter2}\n", ("CG030", "medium")),
        ("    environment: {DB: 'postgres://u:pw@db'}\n", ("CG030", "medium")),
        ("    ports: ['80:80']\n", ("CG040", "medium")),
        ("    network_mode: 'service:x'\n", ("CG072", "medium")),
        ("    pid: 'container:x'\n", ("CG072", "medium")),
        ("    ipc: 'service:x'\n", ("CG072", "medium")),
        ("    device_cgroup_rules: ['c 1:1 r']\n", ("CG023", "critical")),
        ("    device_cgroup_rules: ['b 8:* rwm']\n", ("CG023", "high")),
        ("    device_cgroup_rules: ['b 8:0 m']\n", ("CG023", "medium")),
        ("    device_cgroup_rules: ['c 188:* rwm']\n", ("CG023", "medium")),
    ],
)
def test_setting(tmp_path: Path, snippet: str, expected: tuple[str, str]) -> None:
    assert _graded(tmp_path, snippet) == {expected}


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("security_opt:\n      - no-new-privileges:true", ("CG006", "low")),
        ("read_only: true", ("CG007", "low")),
        ("mem_limit: 256m\n    cpus: 0.5", ("CG050", "low")),
        ("@sha256:" + "0" * 64, ("CG010", "medium")),
    ],
)
def test_missing_hardening(tmp_path: Path, line: str, expected: tuple[str, str]) -> None:
    assert line in HARDENED_SERVICE
    body = HARDENED_SERVICE.replace(line, "")
    assert {(f.rule_id, f.severity.value) for f in analyze_file(write_compose(tmp_path, body))} == {
        expected
    }


@pytest.mark.parametrize(
    ("option", "rule_id"),
    [
        ("seccomp=unconfined", "CG060"),
        ("systempaths=unconfined", "CG060"),
        ("label=type:spc_t", "CG061"),
    ],
)
def test_sandbox_option(tmp_path: Path, option: str, rule_id: str) -> None:
    body = HARDENED_SERVICE.replace(
        "      - no-new-privileges:true\n",
        "      - no-new-privileges:true\n      - " + option + "\n",
    )
    findings = analyze_file(write_compose(tmp_path, body))
    assert [(f.rule_id, f.severity.value) for f in findings] == [(rule_id, "high")]


@pytest.mark.parametrize(
    "snippet",
    [
        "    privileged: false\n",
        "    network_mode: bridge\n",
        "    pid: private\n",
        "    ipc: private\n",
        "    uts: private\n",
        "    use_api_socket: false\n",
    ],
)
def test_safe_values_are_clean(tmp_path: Path, snippet: str) -> None:
    assert _graded(tmp_path, snippet) == set()


@pytest.mark.parametrize(
    ("image", "flagged"),
    [
        ("nginx:1.27", False),
        ("localhost:5000/nginx:1.27", False),
        ("localhost:5000/nginx", True),
        ("nginx:${TAG:-latest}", True),
        ("${IMAGE:-nginx:1.27}", False),
        ("${IMAGE}", False),
        ("nginx@${DIGEST}", False),
        ("${REGISTRY}/nginx", True),
    ],
)
def test_image_tag(tmp_path: Path, image: str, flagged: bool) -> None:
    body = HARDENED_SERVICE.replace("nginx@sha256:" + "0" * 64, image)
    found = {f.rule_id for f in analyze_file(write_compose(tmp_path, body))}
    assert found == ({"CG010"} if flagged else set())


@pytest.mark.parametrize("limit", ["mem_limit: 256m", "cpus: 0.5", "cpu_quota: 50000"])
def test_either_resource_limit_is_enough(tmp_path: Path, limit: str) -> None:
    body = HARDENED_SERVICE.replace("mem_limit: 256m\n    cpus: 0.5", limit)
    assert analyze_file(write_compose(tmp_path, body)) == []


@pytest.mark.parametrize("limit", ["mem_limit: 0", "cpus: '0.0'", "mem_limit: 0m"])
def test_zero_limit_means_unlimited(tmp_path: Path, limit: str) -> None:
    body = HARDENED_SERVICE.replace("mem_limit: 256m\n    cpus: 0.5", limit)
    assert {f.rule_id for f in analyze_file(write_compose(tmp_path, body))} == {"CG050"}


@pytest.mark.parametrize("option", ["no-new-privileges", "no-new-privileges=1"])
def test_no_new_privileges_spellings(tmp_path: Path, option: str) -> None:
    body = HARDENED_SERVICE.replace("no-new-privileges:true", option)
    assert analyze_file(write_compose(tmp_path, body)) == []


def test_ports_are_moot_with_host_networking(tmp_path: Path) -> None:
    snippet = "    network_mode: host\n    ports: ['80:80']\n"
    assert _graded(tmp_path, snippet) == {("CG002", "high")}

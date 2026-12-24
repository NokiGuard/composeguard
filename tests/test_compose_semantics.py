"""Settings that only look safe until Compose has interpreted the file."""

from __future__ import annotations

from pathlib import Path

import pytest

from composeguard.analyzer import Finding, analyze_file
from tests.helpers import HARDENED_SERVICE, write_compose


def _analyze(tmp_path: Path, snippet: str) -> list[Finding]:
    return analyze_file(write_compose(tmp_path, HARDENED_SERVICE + snippet))


@pytest.mark.parametrize(
    ("snippet", "rule_id"),
    [
        ("privileged: 'true'", "CG001"),
        ("privileged: ${P:-true}", "CG001"),
        ("network_mode: ${NM:-host}", "CG002"),
        ("pid: ${P:-host}", "CG003"),
        ("cap_drop: [ALL]\n    cap_add: ['${CAP:-SYS_ADMIN}']", "CG004"),
        ("user: ${UID:-0}", "CG008"),
        ("volumes: ['${SOCK:-/var/run/docker.sock}:/var/run/docker.sock']", "CG020"),
        ("volumes: [{type: bind, source: '${D:-/etc}', target: /d}]", "CG021"),
        ("devices: ['${DISK:-/dev/sda}:/dev/sda']", "CG022"),
        ("environment: {POSTGRES_PASSWORD: '${DB_PASS:-changeme123}'}", "CG034"),
        ("environment: {DB: 'postgres://u:${PW:-hunter2}@db/x'}", "CG030"),
        ("environment: {X: '${GH:-ghp_abcdefghijklmnopqrstuv}'}", "CG031"),
        ("build: {args: {NPM_TOKEN: '${T:-abcd1234}'}}", "CG032"),
        ("ports: ['${PORT:-8080}:80']", "CG040"),
        ("ports: ['${PORT:?set it}:80']", "CG040"),
        ("ports: ['${IP:-0.0.0.0}:8080:80']", "CG040"),
        ("oom_kill_disable: 'true'", "CG051"),
    ],
)
def test_interpreted_value_is_flagged(tmp_path: Path, snippet: str, rule_id: str) -> None:
    assert [f.rule_id for f in _analyze(tmp_path, f"    {snippet}\n")] == [rule_id]


@pytest.mark.parametrize(
    "snippet",
    [
        "ports: ['${IP:-127.0.0.1}:8080:80']",
        "environment: {DB_PASSWORD: '${DB_PASSWORD:?required}', T_TOKEN: '${T:-}'}",
        "environment: {SERVICE_NAME: sk-learn-model-server-production}",
        # Anonymous volumes: container paths, nothing on the host is touched.
        "volumes: [/run, /etc/nginx/conf.d, /var/lib/mysql]",
        "volumes: [{type: bind, source: /sys, target: /s, read_only: 'true'}]\n    x-ok: 1",
    ],
)
def test_interpreted_value_does_not_fail_the_gate(tmp_path: Path, snippet: str) -> None:
    findings = _analyze(tmp_path, f"    {snippet}\n")
    if "source: /sys" in snippet:
        assert [(f.rule_id, f.severity.value) for f in findings] == [("CG021", "medium")]
    else:
        assert findings == []


def test_quoted_read_only_counts_as_hardened(tmp_path: Path) -> None:
    body = HARDENED_SERVICE.replace("read_only: true", "read_only: 'true'")
    assert analyze_file(write_compose(tmp_path, body)) == []


def test_unquoted_base60_port_is_reported_as_written(tmp_path: Path) -> None:
    (finding,) = _analyze(tmp_path, "    ports: [22:22]\n")
    assert "'22:22'" in finding.message


def test_use_api_socket_is_critical(tmp_path: Path) -> None:
    (finding,) = _analyze(tmp_path, "    use_api_socket: true\n")
    assert (finding.rule_id, finding.severity.value) == ("CG020", "critical")


# --- named volumes that are bind mounts ----------------------------------------


@pytest.mark.parametrize(
    ("volume", "options", "expected"),
    [
        ("data:/x", "o: bind, device: /", ("CG021", "critical")),
        ("data:/x:ro", "o: bind, device: /", ("CG021", "high")),
        ("data:/x", "o: 'bind,ro', device: /", ("CG021", "high")),
        ("data:/x", "o: rbind, device: '${ROOT:-/}'", ("CG021", "critical")),
        ("data:/x", "o: bind, device: /var/run", ("CG020", "critical")),
        ("data:/x", "o: bind, device: /srv/appdata", None),
        ("data:/x", "o: 'addr=10.0.0.2', device: ':/etc'", None),
        ("other:/x", "o: bind, device: /", None),
    ],
)
def test_named_bind_volume(
    tmp_path: Path, volume: str, options: str, expected: tuple[str, str] | None
) -> None:
    findings = _analyze(
        tmp_path,
        f"    volumes: ['{volume}']\n"
        f"volumes:\n  other:\n  data:\n    driver_opts: {{type: none, {options}}}\n",
    )
    assert [(f.rule_id, f.severity.value) for f in findings] == ([expected] if expected else [])
    if expected:
        assert findings[0].service == "app"
        assert "named volume 'data'" in findings[0].message


# --- pre_start init containers ---------------------------------------------------


def test_pre_start_steps_are_checked(tmp_path: Path) -> None:
    findings = _analyze(
        tmp_path,
        "    pre_start:\n"
        "      - {command: [a], user: root}\n"
        "      - {command: [b], privileged: true, volumes: ['/:/host']}\n",
    )
    assert {(f.rule_id, f.service) for f in findings} == {
        ("CG001", "app.pre_start[1]"),
        ("CG021", "app.pre_start[1]"),
    }

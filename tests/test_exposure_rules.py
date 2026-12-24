"""CG024, CG033, CG034, CG041 and CG042."""

from __future__ import annotations

from pathlib import Path

import pytest

from composeguard.analyzer import Finding, analyze_file
from tests.helpers import HARDENED_SERVICE, write_compose


def _analyze(tmp_path: Path, snippet: str) -> list[Finding]:
    return analyze_file(write_compose(tmp_path, HARDENED_SERVICE + snippet))


def _graded(tmp_path: Path, snippet: str) -> list[tuple[str, str]]:
    return [(f.rule_id, f.severity.value) for f in _analyze(tmp_path, snippet)]


# --- CG024: credential directories --------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        "~/.ssh",
        "~/.ssh/",
        "~/.ssh/id_ed25519",
        "$HOME/.aws",
        "${HOME}/.kube/config",
        "/home/me/.gnupg",
        "/root/.ssh",
        "/Users/me/.config/gcloud",
        "~/.docker",
        "~/.docker/config.json",
        "/home/me/apps/../.ssh",
    ],
)
def test_credential_mount(tmp_path: Path, source: str) -> None:
    assert _graded(tmp_path, f"    volumes: ['{source}:/x:ro']\n") == [("CG024", "high")]


@pytest.mark.parametrize(
    "source",
    [
        "./.ssh",
        "/opt/gitea/.ssh",
        "~/.sshd",
        "~/.ssh/known_hosts",
        "~/.ssh/id_ed25519.pub",
        "~/.ssh/authorized_keys",
        "~/.docker/cli-plugins",
        "./deploy_key",
    ],
)
def test_not_a_credential_mount(tmp_path: Path, source: str) -> None:
    assert _graded(tmp_path, f"    volumes: ['{source}:/x:ro']\n") == []


def test_writable_authorized_keys(tmp_path: Path) -> None:
    snippet = "    volumes: ['~/.ssh/authorized_keys:/x']\n"
    assert _graded(tmp_path, snippet) == [("CG024", "high")]


# --- CG033: secrets outside environment -----------------------------------------


@pytest.mark.parametrize(
    ("snippet", "severity"),
    [
        ("command: redis-server --requirepass hunter2", "medium"),
        ("command: [app, --db-password=hunter2]", "medium"),
        ("command: [sh, -c, 'app --token \"abc\"']", "medium"),
        ("command: tunnel run --token eyJhIjoiYWJj", "medium"),
        ("command: ADMIN_PASSWORD=hunter2 app", "medium"),
        ("command: app postgres://u:pw@db/x", "medium"),
        ("entrypoint: [app, --api-key, abc]", "medium"),
        ("command: app --token ${T:-abc}", "medium"),
        ("command: app --token ghp_abcdefghijklmnopqrstuv", "high"),
        ("healthcheck: {test: [CMD, mysqladmin, ping, --password=hunter2]}", "medium"),
        ("post_start: [{command: app --token abc}]", "medium"),
    ],
)
def test_secret_in_command(tmp_path: Path, snippet: str, severity: str) -> None:
    findings = _analyze(tmp_path, f"    {snippet}\n")
    # A token is also the argument of --token, but it is one problem.
    assert ("CG033", severity) in [(f.rule_id, f.severity.value) for f in findings]
    assert {f.rule_id for f in findings} == {"CG033"}
    assert not any("hunter2" in f.message or "ghp_" in f.message for f in findings)


def test_token_argument_is_reported_once(tmp_path: Path) -> None:
    snippet = "    command: app --token ghp_abcdefghijklmnopqrstuv\n"
    assert _graded(tmp_path, snippet) == [("CG033", "high")]


@pytest.mark.parametrize(
    "command",
    [
        "tunnel run",
        "app --token ${TOKEN}",
        "app --token $$TOKEN",
        "app --password=$$(cat /run/secrets/pw)",
        "app --password-file /run/secrets/pw",
        "app --token /run/secrets/token",
        "mysqld --default-authentication-plugin=mysql_native_password",
        "app --token --verbose",
        "app --password",
        "app --max-tokens 4096",
    ],
)
def test_no_secret_in_command(tmp_path: Path, command: str) -> None:
    assert _graded(tmp_path, f"    command: {command}\n") == []


def test_hook_environment_is_checked(tmp_path: Path) -> None:
    (finding,) = _analyze(
        tmp_path, "    pre_stop: [{command: x, environment: {DB_PASSWORD: hunter2}}]\n"
    )
    assert (finding.rule_id, finding.service) == ("CG030", "app.pre_stop[0]")


@pytest.mark.parametrize(
    ("section", "expected"),
    [
        ("configs: {c: {content: 'key = ghp_abcdefghijklmnopqrstuv'}}", ("CG033", "high")),
        ("configs: {c: {content: 'db = postgres://u:pw@db'}}", ("CG033", "medium")),
        ("configs: {c: {content: 'debug = true'}, d: {file: ./x}, e: }", None),
        (
            "volumes: {nas: {driver_opts: {type: cifs, o: 'username=me,password=hunter2'}}}",
            ("CG033", "medium"),
        ),
        ("volumes: {nas: {driver_opts: {type: cifs, o: 'username=me,password=${PW}'}}}", None),
        ("volumes: {nas: {driver_opts: {type: nfs, o: 'addr=10.0.0.2,rw'}}, x: }", None),
    ],
)
def test_top_level_secrets(tmp_path: Path, section: str, expected: tuple[str, str] | None) -> None:
    findings = _analyze(tmp_path, f"{section}\n")
    assert [(f.rule_id, f.severity.value) for f in findings] == ([expected] if expected else [])
    assert all(f.service is None for f in findings)


# --- CG034: default passwords ------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("${PG_PASS:-authentik}", "falls back"),
        ("${PG_PASS-authentik}", "falls back"),
        ("changeme", "well-known"),
        ("Password", "well-known"),
    ],
)
@pytest.mark.parametrize("template", ["{{DB_PASSWORD: '{0}'}}", "['DB_PASSWORD={0}']"])
def test_default_password(tmp_path: Path, template: str, value: str, message: str) -> None:
    (finding,) = _analyze(tmp_path, f"    environment: {template.format(value)}\n")
    assert (finding.rule_id, finding.severity.value) == ("CG034", "medium")
    assert message in finding.message
    assert "authentik" not in finding.message


@pytest.mark.parametrize(
    ("value", "rule_id"),
    [
        ("${PG_PASS:?set it}", None),
        ("${PG_PASS:-}", None),
        ("${PG_PASS:-${OTHER}}", None),
        ("${PG_PASS:-ghp_abcdefghijklmnopqrstuv}", "CG031"),
        ("hunter2", "CG030"),
    ],
)
def test_other_passwords_are_not_cg034(tmp_path: Path, value: str, rule_id: str | None) -> None:
    findings = _analyze(tmp_path, f"    environment: {{DB_PASSWORD: '{value}'}}\n")
    assert [f.rule_id for f in findings] == ([rule_id] if rule_id else [])


# --- CG041: authentication disabled ---------------------------------------------------


@pytest.mark.parametrize(
    ("setting", "port"),
    [
        ("environment: {POSTGRES_HOST_AUTH_METHOD: trust}", 5432),
        ("environment: {MYSQL_ALLOW_EMPTY_PASSWORD: 'no'}", 3306),
        ("environment: ['MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1']", 3306),
        ("environment: ['xpack.security.enabled=false']", 9200),
        ("environment: {TRAEFIK_API_INSECURE: true}", 8080),
        ("command: --api.insecure=true", 8080),
        ("command: [--api.insecure]", 8080),
        ("command: code-server --auth none", 8080),
        ("command: code-server --auth=none", 8080),
    ],
)
def test_auth_disabled(tmp_path: Path, setting: str, port: int) -> None:
    def cg041(extra: str) -> list[str]:
        findings = _analyze(tmp_path, f"    {setting}\n{extra}")
        return [f.severity.value for f in findings if f.rule_id == "CG041"]

    assert cg041("") == ["medium"]
    assert cg041(f"    ports: ['127.0.0.1:{port}:{port}']\n") == ["medium"]
    assert cg041("    ports: ['9999:9999']\n") == ["medium"]
    assert cg041(f"    ports: ['9999:{port}/tcp']\n") == ["high"]
    assert cg041(f"    ports: [{port}]\n") == ["high"]
    assert cg041(f"    ports: ['{port - 1}-{port + 1}:{port - 1}-{port + 1}']\n") == ["high"]
    assert cg041(f"    ports: [{{target: {port}, host_ip: 192.168.1.5}}]\n") == ["high"]
    assert cg041("    network_mode: host\n") == ["high"]


@pytest.mark.parametrize(
    "setting",
    [
        "environment: {POSTGRES_HOST_AUTH_METHOD: scram-sha-256}",
        "environment: {MYSQL_ALLOW_EMPTY_PASSWORD: ''}",
        "environment: {MYSQL_ALLOW_EMPTY_PASSWORD: '${X}'}",
        "environment: {xpack.security.enabled: true}",
        "command: --api.insecure=false",
        "command: code-server --auth password",
    ],
)
def test_auth_not_disabled(tmp_path: Path, setting: str) -> None:
    assert _graded(tmp_path, f"    {setting}\n") == []


# --- CG042: Docker API over TCP ----------------------------------------------------------


@pytest.mark.parametrize(
    ("snippet", "severity"),
    [
        ("ports: ['2375:2375']", "critical"),
        ("ports: ['12375:2375']", "critical"),
        ("environment: {DOCKER_TLS_CERTDIR: ''}", "medium"),
        ("environment: ['DOCKER_TLS_CERTDIR=']", "medium"),
        ("command: dockerd -H tcp://0.0.0.0:2375", "medium"),
        ("command: [dockerd, '--host=tcp://0.0.0.0:2375']", "medium"),
        ("command: [dockerd, -H, unix:///run/docker.sock, -H, 'tcp://[::]:2375']", "medium"),
        ("command: [dockerd, -H, 'tcp://:2375']", "medium"),
    ],
)
def test_docker_api(tmp_path: Path, snippet: str, severity: str) -> None:
    findings = [f for f in _analyze(tmp_path, f"    {snippet}\n") if f.rule_id == "CG042"]
    assert [f.severity.value for f in findings] == [severity]


def test_published_socket_proxy_is_high(tmp_path: Path) -> None:
    body = HARDENED_SERVICE.replace("nginx@", "tecnativa/docker-socket-proxy@")
    findings = analyze_file(write_compose(tmp_path, body + "    ports: ['2375:2375']\n"))
    assert ("CG042", "high") in [(f.rule_id, f.severity.value) for f in findings]


@pytest.mark.parametrize(
    "snippet",
    [
        "environment: {DOCKER_HOST: 'tcp://socket-proxy:2375'}",
        "environment: {DOCKER_TLS_CERTDIR: }",
        "environment: {DOCKER_TLS_CERTDIR: /certs}",
        "ports: ['127.0.0.1:2375:2375']",
        "command: dockerd -H tcp://127.0.0.1:2375",
        "command: dockerd -H unix:///run/docker.sock",
        "command: docker -H tcp://socket-proxy:2375 ps",
        "command: --providers.docker.endpoint=tcp://socket-proxy:2375",
        "expose: [2375]",
    ],
)
def test_docker_api_not_exposed(tmp_path: Path, snippet: str) -> None:
    assert _graded(tmp_path, f"    {snippet}\n") == []


@pytest.mark.parametrize(
    "ports", ["['abc:def']", "[{target: x}]", "[[1]]", "['1:99999999999999999999']", "80", "['']"]
)
def test_odd_ports_do_not_crash(tmp_path: Path, ports: str) -> None:
    snippet = f"    ports: {ports}\n    environment: {{TRAEFIK_API_INSECURE: true}}\n"
    assert ("CG041", "medium") in _graded(tmp_path, snippet)

"""CG012, CG013, CG014, CG025, CG062, CG074, and top-level jobs."""

from __future__ import annotations

from pathlib import Path

import pytest

from composeguard.analyzer import analyze, analyze_file
from tests.helpers import HARDENED_SERVICE, write_compose

_SHA = "0123456789abcdef0123456789abcdef01234567"
_DIGEST = "sha256:" + "0" * 64


def _graded(tmp_path: Path, body: str) -> list[tuple[str, str]]:
    return [(f.rule_id, f.severity.value) for f in analyze_file(write_compose(tmp_path, body))]


@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        # CG012
        ("build: https://github.com/x/y.git", [("CG012", "medium")]),
        ("build: {context: 'https://github.com/x/y.git#main:sub'}", [("CG012", "medium")]),
        ("build: git@github.com:x/y.git", [("CG012", "medium")]),
        ("build: github.com/x/y", [("CG012", "medium")]),
        (
            "build: {additional_contexts: ['a=https://github.com/x/y.git', b=./b]}",
            [("CG012", "medium")],
        ),
        ("build: {additional_contexts: {a: 'https://x.org/a.tgz'}}", [("CG012", "medium")]),
        (f"build: 'https://github.com/x/y.git#{_SHA}'", []),
        (f"build: 'https://github.com/x/y.git#{_SHA}:sub'", []),
        (f"build: 'https://github.com/x/y.git?ref=main&commit={_SHA}'", []),
        ("build: ./github.com/x", []),
        ("build: {context: .}", []),
        # CG013, on a service
        ("extends: {file: 'https://github.com/x/y.git', service: a}", [("CG013", "medium")]),
        ("extends: {file: ./common.yml, service: a}", []),
        # CG014
        ("provider: {type: ./setup.sh}", [("CG014", "high")]),
        ("provider: {type: awesomecloud}", [("CG014", "medium")]),
        ("provider: {type: model}", []),
        # CG025
        ("volumes: ['/mnt:/mnt:rw,rshared']", [("CG025", "medium")]),
        (
            "volumes: [{type: bind, source: /mnt, target: /m, bind: {propagation: shared}}]",
            [("CG025", "medium")],
        ),
        ("volumes: ['/mnt:/shared:rslave', '/mnt/shared:/x']", []),
        # CG062
        ("build: {context: ., privileged: true}", [("CG062", "high")]),
        ("build: {context: ., entitlements: [security.insecure]}", [("CG062", "high")]),
        ("build: {context: ., network: host}", [("CG062", "medium")]),
        ("build: {context: ., entitlements: [network.host]}", [("CG062", "medium")]),
        ("build: {context: ., network: none, privileged: false}", []),
        # CG074
        ("post_start: [{command: x}, {command: y, privileged: 'true'}]", [("CG074", "high")]),
        ("pre_stop: [{command: x, privileged: true}]", [("CG074", "high")]),
        ("post_start: [{command: x, user: root}]", []),
    ],
)
def test_service_rule(tmp_path: Path, snippet: str, expected: list[tuple[str, str]]) -> None:
    assert _graded(tmp_path, HARDENED_SERVICE + f"    {snippet}\n") == expected


@pytest.mark.parametrize(
    ("include", "expected"),
    [
        ("[oci://docker.io/u/app:latest]", [("CG013", "medium")]),
        ("[{path: ['https://github.com/x/y.git', ./local.yml]}]", [("CG013", "medium")]),
        (f"['oci://docker.io/u/app@{_DIGEST}']", [("CG013", "low")]),
        ("[../common/compose.yaml]", []),
    ],
)
def test_include(tmp_path: Path, include: str, expected: list[tuple[str, str]]) -> None:
    assert _graded(tmp_path, f"include: {include}\n{HARDENED_SERVICE}") == expected


def test_provider_service_needs_no_container_hardening(tmp_path: Path) -> None:
    body = "services: {db: {provider: {type: awesomecloud}}}\n"
    assert _graded(tmp_path, body) == [("CG014", "medium")]


# --- jobs --------------------------------------------------------------------------


def test_jobs_are_checked_like_services(tmp_path: Path) -> None:
    body = HARDENED_SERVICE.replace("services:", "jobs:").replace("  app:", "  backup:") + (
        "    triggers: {manual: true}\n"
        "    privileged: true\n"
        "    volumes: ['root:/host']\n"
        "volumes: {root: {driver_opts: {type: none, o: bind, device: /}}}\n"
    )
    findings = analyze_file(write_compose(tmp_path, body))
    assert [(f.rule_id, f.service) for f in findings] == [
        ("CG001", "jobs.backup"),
        ("CG021", "jobs.backup"),
    ]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("jobs: []\n", "No 'services:'"),
        ("jobs: {}\n", "No 'services:'"),
        ("jobs: {a: {triggers: {manual: true}}, b: x}\n", "Job 'b' must be a mapping"),
        ("services: {a: {image: x}}\njobs: []\n", "'jobs' must be a mapping"),
        # A GitHub Actions workflow, not a Compose file.
        ("on: push\njobs: {a: {runs-on: ubuntu-latest, steps: []}}\n", "No 'services:'"),
    ],
)
def test_malformed_or_foreign_jobs_are_an_error(tmp_path: Path, body: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        analyze(write_compose(tmp_path, body))

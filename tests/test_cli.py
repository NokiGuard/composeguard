from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from composeguard import cli
from composeguard.analyzer import Analysis, analyze
from composeguard.cli import main
from tests.helpers import HARDENED_SERVICE, write_compose

EXAMPLES = Path(__file__).parent.parent / "examples"


def test_cli_exits_nonzero_on_critical(tmp_path: Path) -> None:
    p = tmp_path / "compose.yml"
    p.write_text(
        "services:\n  app:\n    image: nginx@sha256:abc\n    privileged: true\n", encoding="utf-8"
    )
    rc = main([str(p)])
    assert rc == 1


def test_fail_on_critical_trips_on_critical(tmp_path: Path) -> None:
    p = tmp_path / "compose.yml"
    p.write_text(
        "services:\n  app:\n    image: nginx@sha256:abc\n    privileged: true\n", encoding="utf-8"
    )
    assert main([str(p), "--fail-on", "critical"]) == 1


def test_fail_on_critical_ignores_high(tmp_path: Path) -> None:
    """A high finding must not trip the gate when --fail-on is critical."""
    p = tmp_path / "compose.yml"
    p.write_text(
        "services:\n  app:\n    image: nginx@sha256:abc\n    ipc: host\n", encoding="utf-8"
    )
    assert main([str(p), "--fail-on", "critical"]) == 0


def test_cli_exits_zero_on_clean(tmp_path: Path) -> None:
    p = tmp_path / "compose.yml"
    p.write_text("services:\n  app:\n    image: nginx@sha256:abc\n", encoding="utf-8")
    assert main([str(p)]) == 0


def test_color_always_emits_ansi(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "compose.yml"
    p.write_text(
        "services:\n  app:\n    image: nginx@sha256:abc\n    privileged: true\n", encoding="utf-8"
    )
    main([str(p), "--color", "always"])
    out = capsys.readouterr().out
    assert "\033[" in out
    assert "\033[95m" in out  # critical = bold bright-magenta


def test_color_never_emits_no_ansi(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "compose.yml"
    p.write_text(
        "services:\n  app:\n    image: nginx@sha256:abc\n    privileged: true\n", encoding="utf-8"
    )
    main([str(p), "--color", "never"])
    out = capsys.readouterr().out
    assert "\033[" not in out
    assert "CRITICAL" in out


def test_unreadable_file_exits_2_and_continues(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yml"
    bad.write_text("services:\n  a: [\n", encoding="utf-8")
    good = tmp_path / "good.yml"
    good.write_text(
        "services:\n  app:\n    image: nginx@sha256:abc\n    privileged: true\n", encoding="utf-8"
    )
    rc = main([str(bad), str(tmp_path / "missing.yml"), str(good), "--color", "never"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "Invalid YAML" in captured.err
    assert "missing.yml" in captured.err
    assert "CG001" in captured.out  # later files are still analyzed
    assert "2 file(s) could not be analyzed" in captured.out


def test_ignore_drops_findings_and_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "compose.yml"
    p.write_text(
        "services:\n  app:\n    image: nginx@sha256:abc\n    privileged: true\n", encoding="utf-8"
    )
    rc = main([str(p), "--ignore", "cg001,CG006", "--ignore", "CG007,CG050", "--color", "never"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "CG0" not in out
    assert "0 finding(s)" in out
    assert "4 ignored via --ignore" in out


def test_ignore_rejects_malformed_rule_id(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["compose.yml", "--ignore", "CG01,privileged"])
    assert exc.value.code == 2
    assert "invalid rule id(s): CG01, PRIVILEGED" in capsys.readouterr().err


# --- default gate (the contract CI users rely on) --------------------------------


@pytest.mark.parametrize(
    ("snippet", "exit_code"),
    [
        ("    privileged: true\n", 1),  # critical
        ("    network_mode: host\n", 1),  # high
        ("    ports: ['80:80']\n", 0),  # medium
        ("    cap_add: [CHOWN]\n", 0),  # low
        ("", 0),
    ],
)
def test_default_gate_fails_on_high_and_above(tmp_path: Path, snippet: str, exit_code: int) -> None:
    assert main([str(write_compose(tmp_path, HARDENED_SERVICE + snippet))]) == exit_code


def test_file_with_nothing_to_check_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([str(write_compose(tmp_path, "service: {}\n"))]) == 2
    assert "nothing was checked" in capsys.readouterr().err


def test_every_service_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    body = "services:\n  one: {privileged: true}\n  two: {privileged: true}\n"
    main([str(write_compose(tmp_path, body))])
    out = capsys.readouterr().out
    assert "::one  CG001" in out
    assert "::two  CG001" in out


def test_internal_error_exits_2_and_continues(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def flaky(path: Path) -> Analysis:
        if path.name == "boom.yml":
            raise KeyError("boom")
        return analyze(path)

    monkeypatch.setattr(cli, "analyze", flaky)
    good = write_compose(tmp_path, HARDENED_SERVICE + "    privileged: true\n")
    assert main([str(tmp_path / "boom.yml"), str(good)]) == 2
    captured = capsys.readouterr()
    assert "internal error (KeyError)" in captured.err
    assert "CG001" in captured.out


def test_unfollowed_references_are_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    body = "include: [other.yml]\n" + HARDENED_SERVICE + "    extends: {file: b.yml, service: b}\n"
    assert main([str(write_compose(tmp_path, body))]) == 0
    err = capsys.readouterr().err
    assert "warning" in err
    assert "'include:' is not followed" in err
    assert "incomplete for: app" in err


# --- untrusted text in output ------------------------------------------------------


def test_output_cannot_be_forged(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    body = (
        'services:\n  "web\\n::error::forged\\e[2K\\r\\u202e":\n    privileged: true\n'
        '    volumes: ["/\\e]0;x\\a\\n/docker.sock:/s"]\n'
    )
    main([str(write_compose(tmp_path, body)), "--color", "never"])
    out = capsys.readouterr().out
    assert not any(line.startswith("::") for line in out.splitlines())
    assert out.replace("\n", "").isprintable()
    assert "web\\n::error::forged\\x1b[2K" in out


def test_error_messages_cannot_be_forged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    body = 'services: {}\n"a\\n::error::x\\e[2K": 1\n"a\\n::error::x\\e[2K": 2\n'
    assert main([str(write_compose(tmp_path, body))]) == 2
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert "\x1b" not in err


def test_long_values_are_truncated(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    body = HARDENED_SERVICE + f"    volumes: ['/etc/{'a' * 5000}:/x']\n"
    main([str(write_compose(tmp_path, body))])
    assert len(capsys.readouterr().out) < 1500


@pytest.mark.parametrize("name", ["\\ud800", "\\u0416"])
def test_unencodable_names_do_not_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    stream = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    monkeypatch.setattr(sys, "stdout", stream)
    path = write_compose(tmp_path, f'services:\n  "{name}":\n    privileged: true\n')
    assert main([str(path)]) == 1
    stream.flush()
    assert b"CG001" in stream.buffer.getvalue()


def test_no_color_env_disables_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert cli._supports_color("auto")
    monkeypatch.setenv("NO_COLOR", "1")
    assert not cli._supports_color("auto")


# --- examples ------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "exit_code"), [("insecure", 1), ("hardened", 0)])
def test_examples_match_their_readme(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, name: str, exit_code: int
) -> None:
    # On a mismatch, paste the real CLI output into examples/README.md.
    monkeypatch.chdir(EXAMPLES.parent)
    assert main([f"examples/{name}-compose.yml", "--color", "never"]) == exit_code
    readme = (EXAMPLES / "README.md").read_text(encoding="utf-8")
    assert f"```\n{capsys.readouterr().out.strip()}\n```" in readme

"""--ignore CG###:SERVICE and .composeguard.yml."""

from __future__ import annotations

from pathlib import Path

import pytest

from composeguard.cli import main

TWO_SERVICES = "services:\n  one: {privileged: true}\n  two: {privileged: true}\n"
CONFIG = ".composeguard.yml"


@pytest.fixture(autouse=True)
def _in_tmp_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path("compose.yml").write_text(TWO_SERVICES, encoding="utf-8")


def _write(path: str, text: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text, encoding="utf-8")


def _critical(out: str) -> list[str]:
    """The path::service of each CG001 finding."""
    return [line.split()[1] for line in out.splitlines() if "  CG001  " in line]


def test_ignore_one_service(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["compose.yml", "--ignore", "cg001:one"]) == 1
    out = capsys.readouterr().out
    assert _critical(out) == ["compose.yml::two"]
    assert "1 ignored via --ignore." in out


def test_ignore_mixes_scoped_and_global(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["compose.yml", "--ignore", "CG001:one,CG006", "--ignore", "CG001:two"]) == 0
    out = capsys.readouterr().out
    assert "CG001" not in out
    assert "CG006" not in out
    assert "CG007" in out


def test_ignore_service_name_is_exact(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["compose.yml", "--ignore", "CG001:on,CG001:ONE"]) == 1
    assert len(_critical(capsys.readouterr().out)) == 2


def test_ignore_needs_a_service_after_the_colon(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["compose.yml", "--ignore", "CG001:"])
    assert exc.value.code == 2
    assert "missing service name" in capsys.readouterr().err


def test_config_in_current_directory(capsys: pytest.CaptureFixture[str]) -> None:
    _write(CONFIG, "ignore: [{rule: CG001, service: one, reason: Needs it.}]\n")
    assert main(["compose.yml"]) == 1
    out = capsys.readouterr().out
    assert _critical(out) == ["compose.yml::two"]
    assert "1 ignored via .composeguard.yml." in out  # hidden findings are never silent


def test_no_config_shows_everything(capsys: pytest.CaptureFixture[str]) -> None:
    _write(CONFIG, "ignore: [{rule: CG001, reason: x}]\n")
    assert main(["compose.yml"]) == 0
    capsys.readouterr()
    assert main(["compose.yml", "--no-config"]) == 1
    assert "ignored" not in capsys.readouterr().out


def test_config_next_to_the_checked_file_is_not_used(capsys: pytest.CaptureFixture[str]) -> None:
    """A downloaded project must not be able to hide its own findings."""
    _write("downloaded/compose.yml", TWO_SERVICES)
    _write(f"downloaded/{CONFIG}", "ignore: [{rule: CG001, reason: trust me}]\n")
    assert main(["downloaded/compose.yml"]) == 1
    assert main(["downloaded"]) == 1
    assert len(_critical(capsys.readouterr().out)) == 4


def test_config_option_and_file_scope(capsys: pytest.CaptureFixture[str]) -> None:
    """`file` is relative to the config file, not to the current directory."""
    _write("stacks/a/compose.yml", TWO_SERVICES)
    _write("stacks/b/compose.yml", TWO_SERVICES)
    _write("stacks/ok.yml", "ignore: [{rule: CG001, file: a/compose.yml, reason: x}]\n")
    assert main(["--config", "stacks/ok.yml", "stacks"]) == 1
    assert _critical(capsys.readouterr().out) == [
        "stacks/b/compose.yml::one",
        "stacks/b/compose.yml::two",
    ]


@pytest.mark.parametrize("text", ["ignore:\n", "ignore: []\n"])
def test_config_without_entries(text: str) -> None:
    _write(CONFIG, text)
    assert main(["compose.yml"]) == 1


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("ignores: []\n", "unknown setting 'ignores'"),
        ("ignore: CG001\n", "'ignore' must be a list"),
        ("ignore: [CG001]\n", "entry 1 must have 'rule' and 'reason'"),
        ("ignore: [{rule: CG001}]\n", "'reason' is missing"),
        ("ignore: [{rule: CG001, reason: ' '}]\n", "'reason' must be text"),
        ("ignore: [{reason: x}]\n", "'rule' is missing"),
        ("ignore: [{rule: CG001, reason: x}, {rule: CG999, reason: x}]\n", "entry 2: no rule"),
        ("ignore: [{rule: CG001, reason: x, services: one}]\n", "unknown key 'services'"),
        ("ignore: [{rule: CG001, reason: x, service: }]\n", "'service' must be text"),
        ("ignore: [\n", "Invalid YAML"),
        ("- a\n", "must be a mapping"),
    ],
)
def test_broken_config_stops_the_run(
    capsys: pytest.CaptureFixture[str], text: str, message: str
) -> None:
    _write(CONFIG, text)
    assert main(["compose.yml"]) == 2
    captured = capsys.readouterr()
    assert message in captured.err
    assert captured.out == ""


def test_missing_config_option_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["compose.yml", "--config", "nope.yml"]) == 2
    assert "nope.yml" in capsys.readouterr().err

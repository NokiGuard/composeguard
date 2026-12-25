"""Folders and standard input."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest

from composeguard.analyzer import MAX_FILE_BYTES
from composeguard.cli import main
from composeguard.discovery import find_compose_files

BAD = "services:\n  app: {privileged: true}\n"


def _tree(root: Path, *names: str) -> None:
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(BAD, encoding="utf-8")


def _found(root: Path) -> list[str]:
    return [p.relative_to(root).as_posix() for p in find_compose_files(root)[0]]


def _pipe(monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))


# --- folders ------------------------------------------------------------------------


def test_finds_compose_files_in_order(tmp_path: Path) -> None:
    names = [
        "Docker-Compose.YAML",
        "compose.yml",
        "a/compose.override.yaml",
        "a/docker-compose-dev.yml",
        "a/traefik-compose.yml",
        "b/.hidden/docker-compose.prod.yml",
    ]
    _tree(tmp_path, *reversed(names))
    assert _found(tmp_path) == names


def test_skips_other_files(tmp_path: Path) -> None:
    _tree(
        tmp_path,
        ".composeguard.yml",
        "decompose.yml",
        "composer.yml",
        "compose.json",
        "values.yml",
        ".git/compose.yml",
        "app/node_modules/x/compose.yml",
    )
    assert _found(tmp_path) == []


def test_scans_a_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _tree(tmp_path, "a/compose.yml", "b/compose.yml")
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert f"{tmp_path}/a/compose.yml::app  CG001" in out
    assert "across 2 file(s)" in out


def test_leading_dot_slash_is_not_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _tree(tmp_path, "compose.yml")
    monkeypatch.chdir(tmp_path)
    for argument in ("./compose.yml", "compose.yml", "."):
        main([argument])
        assert " compose.yml::app  CG001" in capsys.readouterr().out


def test_folder_without_compose_files_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([str(tmp_path)]) == 2
    assert "no Compose files found" in capsys.readouterr().err


def test_linked_folders_are_reported_not_followed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _tree(tmp_path, "outside/compose.yml", "stacks/compose.yml")
    (tmp_path / "stacks/link").symlink_to(tmp_path / "outside")
    (tmp_path / "stacks/loop").symlink_to(tmp_path / "stacks")
    main([str(tmp_path / "stacks")])
    captured = capsys.readouterr()
    assert "across 1 file(s)" in captured.out
    assert "2 linked folder(s) not followed" in captured.err


@pytest.mark.skipif(os.geteuid() == 0, reason="root can open every folder")
def test_unreadable_folders_are_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _tree(tmp_path, "compose.yml", "data/x.txt")
    (tmp_path / "data").chmod(0)
    try:
        assert main([str(tmp_path)]) == 1
    finally:
        (tmp_path / "data").chmod(0o700)
    assert "1 folder(s) could not be opened" in capsys.readouterr().err


# --- standard input ------------------------------------------------------------------


def test_reads_standard_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _pipe(monkeypatch, BAD.encode())
    assert main(["-"]) == 1
    assert "<stdin>::app  CG001" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "nothing was checked"),  # what a failed `docker compose config` sends
        (b"\xff", "not valid UTF-8"),
        (b"#" * (MAX_FILE_BYTES + 1), "File too large"),
    ],
)
def test_bad_standard_input(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    data: bytes,
    message: str,
) -> None:
    _pipe(monkeypatch, data)
    assert main(["-"]) == 2
    assert message in capsys.readouterr().err


def test_no_arguments_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
    assert "give at least one file or folder" in capsys.readouterr().err

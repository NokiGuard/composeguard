"""Find Compose files in a folder."""

from __future__ import annotations

import re
from pathlib import Path

# compose.yaml, docker-compose.yml, compose.override.yml, traefik-compose.prod.yml, …
_COMPOSE_NAME = re.compile(r"(?i)(?:.*[-_.])?compose(?:[-_.].*)?\.ya?ml")
_SKIPPED_FOLDERS = frozenset({".git", "node_modules"})


def find_compose_files(folder: Path) -> tuple[list[Path], list[str]]:
    """Return the Compose files under `folder`, and notes about what was skipped."""
    found: list[Path] = []
    unreadable: list[str] = []
    linked: list[Path] = []

    def on_error(exc: OSError) -> None:
        unreadable.append(str(exc.filename))

    # Symlinked folders aren't followed: they can loop or leave `folder`.
    for parent, folders, files in folder.walk(on_error=on_error):
        folders[:] = sorted(name for name in folders if name not in _SKIPPED_FOLDERS)
        for name in sorted(files):
            path = parent / name
            if path.is_symlink() and path.is_dir():
                linked.append(path)
            elif _COMPOSE_NAME.fullmatch(name):
                found.append(path)

    notes = []
    if unreadable:
        notes.append(f"{len(unreadable)} folder(s) could not be opened, such as {unreadable[0]}")
    if linked:
        notes.append(f"{len(linked)} linked folder(s) not followed, such as {linked[0]}")
    return found, notes

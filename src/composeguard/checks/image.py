"""Image / supply-chain checks (CG010-CG019)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from composeguard.checks._values import iter_env, iter_workloads
from composeguard.models import CheckFn, Finding, ProjectCheckFn, Severity

# --- CG010: image pinning ---------------------------------------------------


def _check_image(name: str, svc: dict[str, Any]) -> list[Finding]:
    image = svc.get("image")
    if not isinstance(image, str):
        return []
    if svc.get("build") is not None:
        return []  # with build:, image: just names the locally built result
    if "@sha256:" in image:
        return []
    reference = image.rsplit("/", 1)[-1]
    if "$" in reference:
        return []  # tag, digest or whole image comes from a variable: unknown
    if image.endswith(":latest") or ":" not in reference:
        return [
            Finding("CG010", Severity.MEDIUM, f"image {image!r} is unpinned (use a digest)", name)
        ]
    return []


# --- CG012 / CG013: code and config fetched from elsewhere ------------------------

_REMOTE = re.compile(r"(?i)(?:https?|git|ssh|oci)://|git@|github\.com/")
# A full commit (#<sha>, optionally :subdir), an image digest, or a checksum.
_PINNED = re.compile(r"#[0-9a-f]{40}(?::|$)|@sha256:[0-9a-f]{64}|[?&](?:checksum|commit)=[0-9a-f]")


def _build_contexts(build: object) -> Iterator[str]:
    if isinstance(build, str):
        yield build
    elif isinstance(build, dict):
        if isinstance(build.get("context"), str):
            yield build["context"]
        for _name, context in iter_env(build.get("additional_contexts")):
            yield context


def _check_build_context(name: str, svc: dict[str, Any]) -> list[Finding]:
    return [
        Finding(
            "CG012",
            Severity.MEDIUM,
            f"builds from {context!r}, which can change at any time (pin a full commit: #<sha>)",
            name,
        )
        for context in _build_contexts(svc.get("build"))
        if _REMOTE.match(context) and not _PINNED.search(context)
    ]


def _remote_config(name: str | None, field: str, source: object) -> list[Finding]:
    if not isinstance(source, str) or not _REMOTE.match(source):
        return []
    if _PINNED.search(source):
        severity, risk = Severity.LOW, "pinned, but not checked by composeguard"
    else:
        severity, risk = Severity.MEDIUM, "whoever controls it controls this deployment"
    return [Finding("CG013", severity, f"{field} loads remote config {source!r} — {risk}", name)]


def _check_remote_config(data: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    include = data.get("include")
    for entry in include if isinstance(include, list) else [include]:
        paths = entry.get("path") if isinstance(entry, dict) else entry
        for path in paths if isinstance(paths, list) else [paths]:
            out.extend(_remote_config(None, "include", path))
    for name, svc in iter_workloads(data):
        extends = svc.get("extends")
        if isinstance(extends, dict):
            out.extend(_remote_config(name, "extends", extends.get("file")))
    return out


# --- CG014: provider programs ------------------------------------------------------


def _check_provider(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag provider services: Compose runs the named program on the host."""
    provider = svc.get("provider")
    kind = provider.get("type") if isinstance(provider, dict) else None
    if not isinstance(kind, str) or kind == "model":  # Docker's own model runner
        return []
    is_path = "/" in kind or "\\" in kind
    return [
        Finding(
            "CG014",
            Severity.HIGH if is_path else Severity.MEDIUM,
            f"provider {kind!r} runs a program directly on the host as your user, "
            "outside any container",
            name,
        )
    ]


CHECKS: tuple[CheckFn, ...] = (_check_image, _check_build_context, _check_provider)

PROJECT_CHECKS: tuple[ProjectCheckFn, ...] = (_check_remote_config,)

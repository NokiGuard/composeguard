"""Helpers for reading untrusted YAML values safely."""

from __future__ import annotations

import re


def scalar_str(value: object) -> str | None:
    """Return a string for YAML scalars, None for anything else.

    Never str()/repr() a container from untrusted YAML: aliases let a few
    hundred bytes describe a billion-element structure ("billion laughs"),
    and safe_load builds it cheaply by sharing references — it's only
    stringifying that expands it.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str | int | float):
        return str(value)
    return None


# Compose casts strings to booleans with these spellings, case-insensitively.
_TRUE_STRINGS = frozenset({"true", "yes", "on", "y"})


def is_true(value: object) -> bool:
    """True for YAML true and for the strings Compose casts to true."""
    return value is True or (isinstance(value, str) and value.lower() in _TRUE_STRINGS)


_MAX_INTERPOLATION_DEPTH = 32
_INTERPOLATION = re.compile(
    r"\$\$|\$\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<op>:?[-?+])?|(?P<close>\})"
)


def resolve_defaults(value: str) -> str:
    """Replace ${VAR:-default} / ${VAR-default} with the default.

    The default is a literal committed to the file, and what Compose uses when
    the variable is unset. Every other form (${VAR}, ${VAR:?error}, ${VAR:+alt},
    an empty default) has no value we can know, and is reduced to a plain
    ${VAR} so that its ':' can't be mistaken for a separator. '$$' is Compose's
    escape for a literal '$' and is left alone.
    """
    if "${" not in value:
        return value
    # Each open ${...} collects its body; the bottom entry collects the result.
    frames: list[tuple[str, str]] = []
    buffers: list[list[str]] = [[]]
    pos = 0
    for match in _INTERPOLATION.finditer(value):
        buffers[-1].append(value[pos : match.start()])
        pos = match.end()
        if match["name"]:
            if len(frames) >= _MAX_INTERPOLATION_DEPTH:
                raise ValueError("Variable interpolation nested too deep.")
            frames.append((match["name"], match["op"] or ""))
            buffers.append([])
        elif match["close"] and frames:
            name, op = frames.pop()
            body = "".join(buffers.pop())
            buffers[-1].append(body if body and op in {"-", ":-"} else f"${{{name}}}")
        else:
            buffers[-1].append(match[0])
    if frames:
        return value  # unterminated: not something Compose would accept
    buffers[-1].append(value[pos:])
    return "".join(buffers[-1])

"""Secrets pasted into configuration (CG030-CG039)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from composeguard.checks._values import scalar_str
from composeguard.models import CheckFn, Finding, Severity

_SECRET_KEY_PATTERN = re.compile(
    r"(?i)(password|passwd|passphrase|secret|credentials?"
    r"|token(?![a-z])"  # not MAX_TOKENS or TOKENIZER
    r"|(api|access|private|auth|encryption|app)[_-]?key"
    r"|(?<![a-z])pass(?![a-z])"  # DB_PASS, not BYPASS or COMPASS
    r"|(?<=[_-])pwd(?![a-z]))"  # MYSQL_PWD, not the shell's PWD
)

# Keys that point at a secret or describe one, rather than hold it —
# POSTGRES_PASSWORD_FILE is exactly the pattern we want people to use.
_NOT_SECRET_SUFFIX = re.compile(
    r"(?i)_(file|path|dir|url|uri|endpoint|name|type|length|ttl|lifetime|timeout"
    r"|expir[a-z]*|age|days|hours|minutes|seconds|enabled|disabled|required)$"
)

# Values that are flags, not credentials (PASSWORD_AUTH=false, …).
_FLAG_VALUES = frozenset(
    {"true", "false", "yes", "no", "on", "off", "0", "1", "enabled", "disabled", "none"}
)

# '$$' is Compose's escape for a literal '$', so '$$ecret' is a plain value —
# but '$$2b$$10$$…' and friends are password hashes.
_ESCAPED_HASH = re.compile(r"^\$\$[A-Za-z0-9-]+\$")

# scheme://user:password@host with a literal (non-interpolated) password.
# The lookbehind pins the match to the start of the scheme; without it a long
# run of letters is rescanned from every position (quadratic).
_URL_CREDENTIALS = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]*:(?!\$)[^/\s@]+@"
)

# A token may follow a quote, 'Bearer ' or '://', but not other token characters.
_LEFT_EDGE = r"(?<![A-Za-z0-9_-])"

# Known token shapes. A value matching one of these is a confirmed-format
# credential regardless of what the key is called — graded above the
# key-name-only heuristic.
_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub token", re.compile(_LEFT_EDGE + r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("GitHub token", re.compile(_LEFT_EDGE + r"github_pat_[A-Za-z0-9_]{20,}")),
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    # Vendor-prefixed, or one unbroken run containing a digit — so hyphenated
    # names like 'sk-learn-model-server-production' don't match.
    (
        "API secret key",
        re.compile(
            _LEFT_EDGE + r"sk-(?:(?:proj|ant|or|svcacct|admin)-[A-Za-z0-9_-]{20,}"
            r"|(?=[A-Za-z]*[0-9])[A-Za-z0-9]{20,})"
        ),
    ),
    ("Slack token", re.compile(_LEFT_EDGE + r"xox[abeposr]-")),
    ("GitLab token", re.compile(_LEFT_EDGE + r"glpat-[A-Za-z0-9_-]{20,}")),
    ("JWT", re.compile(_LEFT_EDGE + r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)


def _match_token(value: str) -> str | None:
    for label, pattern in _TOKEN_PATTERNS:
        if pattern.search(value):
            return label
    return None


def _iter_env(env: object) -> Iterator[tuple[str, str]]:
    """Yield (key, value) pairs from compose env (list or dict form)."""
    if isinstance(env, list):
        for item in env:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                yield k, v
    elif isinstance(env, dict):
        for k, v in env.items():
            value = "" if v is None else scalar_str(v)
            if isinstance(k, str) and value is not None:
                yield k, value


def _looks_like_secret_key(key: str, value: str) -> bool:
    return (
        _SECRET_KEY_PATTERN.search(key) is not None
        and _NOT_SECRET_SUFFIX.search(key) is None
        and not value.startswith("/run/secrets/")
        and value.lower() not in _FLAG_VALUES
    )


def _is_placeholder(value: str) -> bool:
    # ${VAR} and $VAR interpolations are resolved by compose, not literals.
    # (${VAR:-default} never gets here: the loader substitutes the default.)
    if value.startswith("$$"):
        return _ESCAPED_HASH.match(value) is not None
    return not value or value.startswith("$")


# --- CG030 / CG031: secrets in environment variables --------------------------


def _check_env_secrets(name: str, svc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    for k, v in _iter_env(svc.get("environment")):
        stripped = v.strip()
        if _is_placeholder(stripped):
            continue
        token = _match_token(stripped)
        if token is not None:
            out.append(
                Finding(
                    "CG031",
                    Severity.HIGH,
                    f"env var {k!r} contains what looks like a {token} (use secrets/.env)",
                    name,
                )
            )
        elif _URL_CREDENTIALS.search(stripped):
            out.append(
                Finding(
                    "CG030",
                    Severity.MEDIUM,
                    f"env var {k!r} embeds a password in a URL (use secrets/.env)",
                    name,
                )
            )
        elif _looks_like_secret_key(k, stripped):
            out.append(
                Finding(
                    "CG030",
                    Severity.MEDIUM,
                    f"env var {k!r} looks like a secret with an inline or default value "
                    "(use secrets/.env)",
                    name,
                )
            )
    return out


# --- CG032: secrets in build args ----------------------------------------------


def _check_build_args(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag secrets in build.args — they are baked into image layers forever."""
    build = svc.get("build")
    if not isinstance(build, dict):
        return []
    out: list[Finding] = []
    for k, v in _iter_env(build.get("args")):
        stripped = v.strip()
        if _is_placeholder(stripped):
            continue
        token = _match_token(stripped)
        if token is not None:
            out.append(
                Finding(
                    "CG032",
                    Severity.HIGH,
                    f"build arg {k!r} contains what looks like a {token} — "
                    "build args are baked into image layers",
                    name,
                )
            )
        elif _URL_CREDENTIALS.search(stripped) or _looks_like_secret_key(k, stripped):
            out.append(
                Finding(
                    "CG032",
                    Severity.MEDIUM,
                    f"build arg {k!r} looks like a secret — build args are baked into image layers",
                    name,
                )
            )
    return out


CHECKS: tuple[CheckFn, ...] = (
    _check_env_secrets,
    _check_build_args,
)

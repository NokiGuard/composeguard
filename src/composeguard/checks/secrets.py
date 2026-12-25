"""Secrets pasted into configuration (CG030-CG039)."""

from __future__ import annotations

import re
from typing import Any

from composeguard.checks._values import DefaultedStr, command_words, iter_env
from composeguard.models import CheckFn, Finding, ProjectCheckFn, Severity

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

# Passwords everyone tries first, compared in lower case.
_WELL_KNOWN_PASSWORDS = frozenset(
    {
        "123456",
        "12345678",
        "admin",
        "admin123",
        "change-me",
        "change_me",
        "changeit",
        "changeme",
        "default",
        "example",
        "guest",
        "letmein",
        "mariadb",
        "minioadmin",
        "mysecretpassword",
        "mysql",
        "pass",
        "passwd",
        "password",
        "password123",
        "postgres",
        "qwerty",
        "root",
        "secret",
        "supersecret",
        "test",
        "toor",
        "your_password",
        "yourpassword",
    }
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


# --- CG030 / CG031 / CG034: secrets in environment variables ------------------


def _check_env_secrets(name: str, svc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    for k, v in iter_env(svc.get("environment")):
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
            out.append(_grade_inline_secret(name, k, v))
    return out


def _grade_inline_secret(name: str, key: str, value: str) -> Finding:
    if isinstance(value, DefaultedStr):
        return Finding(
            "CG034",
            Severity.MEDIUM,
            f"env var {key!r} falls back to a password written in this file when the variable "
            "is unset (use ${VAR:?message} to require one)",
            name,
        )
    if value.strip().lower() in _WELL_KNOWN_PASSWORDS:
        return Finding(
            "CG034",
            Severity.MEDIUM,
            f"env var {key!r} is set to a well-known default password",
            name,
        )
    return Finding(
        "CG030",
        Severity.MEDIUM,
        f"env var {key!r} looks like a secret with an inline value (use secrets/.env)",
        name,
    )


# --- CG032: secrets in build args ----------------------------------------------


def _check_build_args(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Flag secrets in build.args — they are baked into image layers forever."""
    build = svc.get("build")
    if not isinstance(build, dict):
        return []
    out: list[Finding] = []
    for k, v in iter_env(build.get("args")):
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


# --- CG033: secrets outside environment -----------------------------------------

_COMMAND_FIELDS = ("command", "entrypoint")
_HOOK_FIELDS = ("post_start", "pre_stop")


def _is_secret_option(option: str) -> bool:
    """True if an option's name ends in a secret word: --token, --db-password.

    Ending matters: --default-authentication-plugin is not a credential.
    """
    key = option.lstrip("-").lower()
    if key in {"requirepass", "masterauth"}:  # redis
        return True
    return any(m.end() == len(key) for m in _SECRET_KEY_PATTERN.finditer(key))


def _is_literal_argument(value: str) -> bool:
    # Any '$' means a Compose variable, or ($$) one the container's shell expands.
    return (
        value != ""
        and "$" not in value
        and not value.startswith(("/", "-"))
        and value.lower() not in _FLAG_VALUES
    )


def _scan_words(name: str | None, where: str, words: list[str]) -> list[Finding]:
    """CG033 for a list of command-line words. Each problem is reported once."""
    problems: dict[str, Severity] = {}
    for index, word in enumerate(words):
        option, has_value, value = word.partition("=")
        value = value.strip("'\"")
        if not has_value and word.startswith("-") and index + 1 < len(words):
            value = words[index + 1]
        token = _match_token(word)
        if token is not None:
            problems[f"contains what looks like a {token}"] = Severity.HIGH
        elif _URL_CREDENTIALS.search(word):
            problems["embeds a password in a URL"] = Severity.MEDIUM
        elif _match_token(value) is not None:
            continue  # reported when the loop reaches the value itself
        elif _is_secret_option(option) and _is_literal_argument(value):
            problems[f"passes {option!r} as plain text"] = Severity.MEDIUM
    return [
        Finding(
            "CG033",
            severity,
            f"{where} {problem} — visible in `docker inspect` and process lists",
            name,
        )
        for problem, severity in problems.items()
    ]


def _check_command_secrets(name: str, svc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    for field in _COMMAND_FIELDS:
        out.extend(_scan_words(name, field, command_words(svc.get(field))))
    healthcheck = svc.get("healthcheck")
    if isinstance(healthcheck, dict):
        out.extend(_scan_words(name, "healthcheck", command_words(healthcheck.get("test"))))
    return out


def _check_hook_secrets(name: str, svc: dict[str, Any]) -> list[Finding]:
    """Lifecycle hooks have a command and environment of their own."""
    out: list[Finding] = []
    for field in _HOOK_FIELDS:
        hooks = svc.get(field)
        if not isinstance(hooks, list):
            continue
        for index, hook in enumerate(hooks):
            if isinstance(hook, dict):
                label = f"{name}.{field}[{index}]"
                out.extend(_check_env_secrets(label, hook))
                out.extend(_scan_words(label, "command", command_words(hook.get("command"))))
    return out


def _check_top_level_secrets(data: dict[str, Any]) -> list[Finding]:
    """CG033 for inline config files and network-share mount options."""
    out: list[Finding] = []
    configs = data.get("configs")
    for cfg_name, config in configs.items() if isinstance(configs, dict) else ():
        content = config.get("content") if isinstance(config, dict) else None
        if not isinstance(content, str):
            continue
        token = _match_token(content)
        where = f"config {str(cfg_name)!r}"
        if token is not None:
            message = f"{where} contains what looks like a {token} (use secrets/.env)"
            out.append(Finding("CG033", Severity.HIGH, message))
        elif _URL_CREDENTIALS.search(content):
            message = f"{where} embeds a password in a URL (use secrets/.env)"
            out.append(Finding("CG033", Severity.MEDIUM, message))

    volumes = data.get("volumes")
    for vol_name, volume in volumes.items() if isinstance(volumes, dict) else ():
        opts = volume.get("driver_opts") if isinstance(volume, dict) else None
        flags = opts.get("o") if isinstance(opts, dict) else None
        if not isinstance(flags, str):
            continue
        for flag in flags.split(","):
            key, _, value = flag.strip().partition("=")
            if _is_secret_option(key) and _is_literal_argument(value):
                message = (
                    f"volume {str(vol_name)!r} has a {key!r} mount option in plain text "
                    "(use a variable)"
                )
                out.append(Finding("CG033", Severity.MEDIUM, message))
                break
    return out


CHECKS: tuple[CheckFn, ...] = (
    _check_env_secrets,
    _check_build_args,
    _check_command_secrets,
    _check_hook_secrets,
)

PROJECT_CHECKS: tuple[ProjectCheckFn, ...] = (_check_top_level_secrets,)

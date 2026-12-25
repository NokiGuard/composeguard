from __future__ import annotations

import argparse
import io
import os
import sys
import textwrap
from pathlib import Path

from composeguard import __version__
from composeguard.analyzer import Analysis, Finding, Severity, analyze, analyze_stream
from composeguard.discovery import find_compose_files
from composeguard.ignores import CONFIG_NAME, Ignore, load_config, parse_ignores
from composeguard.rules import RULES

# ANSI escapes. Stdlib-only on purpose — no `colorama` / `rich` dependency.
_RESET = "\033[0m"
_BOLD = "\033[1m"
_YELLOW = "\033[33m"
_GREY = "\033[90m"
_BRIGHT_RED = "\033[91m"
_BRIGHT_MAGENTA = "\033[95m"

# Severity → ANSI prefix. Roughly mirrors Grype's palette: critical = bold
# magenta, high = bold red, medium = yellow, low = grey.
_SEVERITY_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: _BOLD + _BRIGHT_MAGENTA,
    Severity.HIGH: _BOLD + _BRIGHT_RED,
    Severity.MEDIUM: _YELLOW,
    Severity.LOW: _GREY,
}


def _ignores(value: str) -> list[Ignore]:
    """argparse type for --ignore."""
    try:
        return parse_ignores(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _known_rule(value: str) -> str:
    """argparse type for --explain."""
    rule_id = value.strip().upper()
    if rule_id not in RULES:
        raise argparse.ArgumentTypeError(f"no rule called {value!r} (see --list-rules)")
    return rule_id


def _supports_color(mode: str) -> bool:
    """Resolve the --color flag (always|never|auto) into a bool."""
    if mode == "always":
        return True
    if mode == "never":
        return False
    # auto: honor https://no-color.org and only color real TTYs.
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


_MAX_FIELD_CHARS = 500


def _safe(text: str) -> str:
    """Make untrusted text safe to print on one line.

    Service names, paths and values come from the file being checked. Raw
    newlines would let it forge output (including CI workflow commands), and
    raw escape codes would let it drive the terminal.
    """
    if len(text) > _MAX_FIELD_CHARS:
        text = text[:_MAX_FIELD_CHARS] + "…"
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii") for ch in text
    )


def _print_note(level: str, path: str, message: str) -> None:
    text = " ".join(message.split())
    print(f"composeguard: {level}: {_safe(path)}: {_safe(text)}", file=sys.stderr)


def _format_finding(path: str, finding: Finding, *, use_color: bool) -> str:
    severity_str = f"{finding.severity.value.upper():<8}"
    if use_color:
        severity_str = f"{_SEVERITY_COLOR[finding.severity]}{severity_str}{_RESET}"
    location = _safe(path)
    if finding.service:
        location += f"::{_safe(finding.service)}"
    return f"{severity_str} {location}  {finding.rule_id}  {_safe(finding.message)}"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="composeguard",
        description="Static analyzer for docker-compose.yml that flags insecure configurations.",
    )
    parser.add_argument("--version", action="version", version=f"composeguard {__version__}")
    parser.add_argument(
        "files",
        nargs="*",
        metavar="PATH",
        help="Compose files to check, folders to search for them, or - for standard input.",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=Severity.HIGH.value,
        help="Exit non-zero if any finding is at this severity or higher (default: high).",
    )
    parser.add_argument(
        "--ignore",
        type=_ignores,
        action="append",
        default=[],
        metavar="CG###[:SERVICE][,...]",
        help="Skip a rule, for one service or for all of them (repeatable). "
        "Ignored findings don't affect the exit code.",
    )
    config = parser.add_mutually_exclusive_group()
    config.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help=f"File of accepted findings. (default: {CONFIG_NAME} in the current directory)",
    )
    config.add_argument(
        "--no-config", action="store_true", help=f"Don't read {CONFIG_NAME}; show everything."
    )
    parser.add_argument("--list-rules", action="store_true", help="List every rule and exit.")
    parser.add_argument(
        "--explain",
        type=_known_rule,
        metavar="CG###",
        help="Explain a rule and how to fix it, and exit.",
    )
    parser.add_argument(
        "--color",
        choices=["auto", "always", "never"],
        default="auto",
        help="Colorize the severity column. (default: auto — color when stdout is a TTY)",
    )
    return parser


def _list_rules() -> str:
    lines = []
    for rule_id, rule in RULES.items():
        severities = "/".join(s.value for s in rule.severities)
        lines.append(f"{rule_id}  {severities:<24}  {rule.title}")
    return "\n".join(lines)


def _explain(rule_id: str) -> str:
    rule = RULES[rule_id]

    def wrap(text: str) -> str:
        # Indented lines are YAML or commands to copy, so they stay as they are.
        return "\n".join(
            f"  {line}"
            if line.startswith(" ")
            else textwrap.fill(line, 80, initial_indent="  ", subsequent_indent="  ")
            for line in text.splitlines()
        )

    return (
        f"{rule_id}: {rule.title}\n"
        f"Severity: {', '.join(s.value for s in rule.severities)}\n\n"
        f"Why it matters\n{wrap(rule.why)}\n\n"
        f"How to fix it\n{wrap(rule.fix)}\n\n"
        f"To accept it for one service: --ignore {rule_id}:SERVICE"
    )


_STDIN = "-"


def _expand(paths: list[str]) -> tuple[list[str], int]:
    """Replace folders with the Compose files in them. Also returns the error count."""
    out: list[str] = []
    errors = 0
    for path in paths:
        if path == _STDIN or not Path(path).is_dir():
            out.append(path)
            continue
        found, notes = find_compose_files(Path(path))
        for note in notes:
            _print_note("warning", path, note)
        if not found:
            _print_note("error", path, "no Compose files found in this folder")
            errors += 1
        out.extend(str(p) for p in found)
    return out, errors


def _analyze(path: str) -> Analysis:
    return analyze_stream(sys.stdin.buffer) if path == _STDIN else analyze(Path(path))


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        print(_list_rules())
        return 0
    if args.explain:
        print(_explain(args.explain))
        return 0
    if not args.files:
        parser.error("give at least one file or folder, or - for standard input")

    threshold = Severity(args.fail_on)
    use_color = _supports_color(args.color)
    # Escape what the output encoding can't represent instead of crashing.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")

    from_flags: list[Ignore] = [ignore for group in args.ignore for ignore in group]
    from_config: list[Ignore] = []
    config: Path = args.config or Path(CONFIG_NAME)
    if args.config or (config.exists() and not args.no_config):
        try:
            from_config = load_config(config)
        except (OSError, ValueError) as exc:
            _print_note("error", str(config), str(exc))
            return 2

    files, errors = _expand(args.files)
    worst = Severity.LOW
    total = 0
    ignored_by_flag = 0
    ignored_by_config = 0
    for path in files:
        label = "<stdin>" if path == _STDIN else str(Path(path))  # ./a.yml is shown as a.yml
        try:
            analysis = _analyze(path)
            resolved = None if path == _STDIN else Path(path).resolve()
        except (OSError, ValueError) as exc:
            # One unreadable file shouldn't hide findings in the others.
            _print_note("error", label, str(exc))
            errors += 1
            continue
        except Exception as exc:
            # A bug in a rule must not look like "insecure" (exit 1) or stop
            # the remaining files from being checked.
            _print_note(
                "error", label, f"internal error ({type(exc).__name__}); please report this"
            )
            errors += 1
            continue
        for note in analysis.notes:
            _print_note("warning", label, note)
        for finding in analysis.findings:
            if any(ignore.matches(finding, resolved) for ignore in from_flags):
                ignored_by_flag += 1
                continue
            if any(ignore.matches(finding, resolved) for ignore in from_config):
                ignored_by_config += 1
                continue
            total += 1
            print(_format_finding(label, finding, use_color=use_color))
            if finding.severity.rank > worst.rank:
                worst = finding.severity

    summary = f"\n{total} finding(s) across {len(files)} file(s)."
    if ignored_by_flag:
        summary += f" {ignored_by_flag} ignored via --ignore."
    if ignored_by_config:
        summary += f" {ignored_by_config} ignored via {_safe(str(config))}."
    if errors:
        summary += f" {errors} file(s) could not be analyzed."
    print(summary)
    # Exit 2 (not 1) on unanalyzable input so CI can tell "insecure" apart
    # from "never checked"; argparse uses 2 for usage errors too.
    if errors:
        return 2
    return 1 if worst.rank >= threshold.rank and total > 0 else 0


if __name__ == "__main__":
    sys.exit(main())

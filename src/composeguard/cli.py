from __future__ import annotations

import argparse
import io
import os
import re
import sys
from pathlib import Path

from composeguard import __version__
from composeguard.analyzer import Finding, Severity, analyze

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


_RULE_ID = re.compile(r"CG\d{3}")


def _rule_ids(value: str) -> set[str]:
    """argparse type for --ignore: comma-separated CG### ids, case-insensitive."""
    ids = {part.strip().upper() for part in value.split(",") if part.strip()}
    bad = sorted(i for i in ids if not _RULE_ID.fullmatch(i))
    if bad:
        raise argparse.ArgumentTypeError(f"invalid rule id(s): {', '.join(bad)} (expected CG###)")
    return ids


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


def _print_note(level: str, path: Path, message: str) -> None:
    text = " ".join(message.split())
    print(f"composeguard: {level}: {_safe(str(path))}: {_safe(text)}", file=sys.stderr)


def _format_finding(path: Path, finding: Finding, *, use_color: bool) -> str:
    severity_str = f"{finding.severity.value.upper():<8}"
    if use_color:
        severity_str = f"{_SEVERITY_COLOR[finding.severity]}{severity_str}{_RESET}"
    location = _safe(str(path))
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
        nargs="+",
        type=Path,
        help="Path(s) to docker-compose.yml file(s) to analyze.",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=Severity.HIGH.value,
        help="Exit non-zero if any finding is at this severity or higher (default: high).",
    )
    parser.add_argument(
        "--ignore",
        type=_rule_ids,
        action="append",
        default=[],
        metavar="CG###[,CG###...]",
        help="Skip these rule ids (repeatable). Ignored findings don't affect the exit code.",
    )
    parser.add_argument(
        "--color",
        choices=["auto", "always", "never"],
        default="auto",
        help="Colorize the severity column. (default: auto — color when stdout is a TTY)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    threshold = Severity(args.fail_on)
    use_color = _supports_color(args.color)
    ignored: set[str] = set().union(*args.ignore)
    # Escape what the output encoding can't represent instead of crashing.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")

    worst = Severity.LOW
    total = 0
    suppressed = 0
    errors = 0
    for path in args.files:
        try:
            analysis = analyze(path)
        except (OSError, ValueError) as exc:
            # One unreadable file shouldn't hide findings in the others.
            _print_note("error", path, str(exc))
            errors += 1
            continue
        except Exception as exc:
            # A bug in a rule must not look like "insecure" (exit 1) or stop
            # the remaining files from being checked.
            _print_note("error", path, f"internal error ({type(exc).__name__}); please report this")
            errors += 1
            continue
        for note in analysis.notes:
            _print_note("warning", path, note)
        findings = analysis.findings
        kept = [f for f in findings if f.rule_id not in ignored]
        suppressed += len(findings) - len(kept)
        findings = kept
        total += len(findings)
        for finding in findings:
            print(_format_finding(path, finding, use_color=use_color))
            if finding.severity.rank > worst.rank:
                worst = finding.severity

    summary = f"\n{total} finding(s) across {len(args.files)} file(s)."
    if suppressed:
        summary += f" {suppressed} ignored via --ignore."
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

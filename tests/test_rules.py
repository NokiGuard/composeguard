"""The rule descriptions must match the checks and the documentation."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from composeguard.analyzer import analyze_file
from composeguard.cli import main
from composeguard.rules import RULES
from tests.helpers import HARDENED_SERVICE, write_compose

ROOT = Path(__file__).parent.parent


def test_rules_match_the_checks() -> None:
    checks = (ROOT / "src/composeguard/checks").glob("*.py")
    source = "".join(p.read_text(encoding="utf-8") for p in checks)
    assert set(re.findall(r'"(CG\d{3})"', source)) == set(RULES)


def test_rules_match_the_documented_table() -> None:
    table = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (CG\d{3}) \| ([^|]+) \|", table, re.MULTILINE)
    assert {i: s.strip() for i, s in rows} == {
        i: " / ".join(rule.severities) for i, rule in RULES.items()
    }


def test_example_findings_have_a_documented_severity() -> None:
    findings = analyze_file(ROOT / "examples/insecure-compose.yml")
    assert {f.rule_id for f in findings} == set(RULES)
    for finding in findings:
        assert finding.severity in RULES[finding.rule_id].severities, finding


@pytest.mark.parametrize("rule_id", RULES)
def test_suggested_yaml_does_not_trigger_the_rule(tmp_path: Path, rule_id: str) -> None:
    lines = [line[2:] for line in RULES[rule_id].fix.splitlines() if line.startswith("  ")]
    if not lines or lines[0].startswith("docker "):
        return
    if lines[0].startswith("DB_PASSWORD"):
        lines = ["environment:", *(f"  {line}" for line in lines)]
    # CG010 offers two alternatives; each line is valid by itself.
    snippets = [[line] for line in lines] if rule_id == "CG010" else [lines]
    for snippet in snippets:
        text = "\n".join(snippet).replace("<digest>", "0" * 64)
        text = text.replace("<40-character commit>", "0" * 40)
        service = yaml.safe_load(HARDENED_SERVICE)["services"]["app"] | yaml.safe_load(text)
        path = write_compose(tmp_path, yaml.safe_dump({"services": {"app": service}}))
        assert rule_id not in {f.rule_id for f in analyze_file(path)}


def test_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-rules"]) == 0
    assert [line[:5] for line in capsys.readouterr().out.splitlines()] == list(RULES)


@pytest.mark.parametrize("rule_id", RULES)
def test_explain(rule_id: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--explain", rule_id.lower()]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"{rule_id}: {RULES[rule_id].title}\n")
    assert "How to fix it" in out
    assert max(map(len, out.splitlines())) <= 80


def test_explain_unknown_rule(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--explain", "CG999"])
    assert exc.value.code == 2
    assert "no rule called 'CG999'" in capsys.readouterr().err

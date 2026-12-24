"""Loader tests: read YAML as Compose does, and stay safe on hostile input."""

from __future__ import annotations

from pathlib import Path

import pytest

from composeguard.analyzer import analyze_file
from composeguard.checks._values import is_true, resolve_defaults
from composeguard.loader import load_compose
from tests.helpers import HARDENED_SERVICE, write_compose

# --- ${VAR:-default} ---------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("plain", "plain"),
        ("${A:-x}", "x"),
        ("${A-x}", "x"),
        ("${A:-/run/docker.sock}:/s", "/run/docker.sock:/s"),
        ("${A:-1}:${B:-2}", "1:2"),
        ("${A:-${B:-deep}}", "deep"),
        ("${A:-${B}}", "${B}"),
        ('${A:-{"k":1}}', '{"k":1}'),
        # No knowable value: reduced to a plain reference, without the ':'.
        ("${A}:80", "${A}:80"),
        ("${A:?required}:80", "${A}:80"),
        ("${A:+alt}:80", "${A}:80"),
        ("${A:-}:80", "${A}:80"),
        # '$$' escapes the '$', so this is not an interpolation.
        ("$${A:-x}", "$${A:-x}"),
        ("$A", "$A"),
        ("${A:-x", "${A:-x"),
        ("a}b${A:-x}", "a}bx"),
    ],
)
def test_resolve_defaults(value: str, expected: str) -> None:
    assert resolve_defaults(value) == expected


def test_deeply_nested_interpolation_is_rejected() -> None:
    with pytest.raises(ValueError, match="too deep"):
        resolve_defaults("${A:-" * 100_000 + "x" + "}" * 100_000)


# --- booleans ----------------------------------------------------------------


@pytest.mark.parametrize("value", [True, "true", "TRUE", "yes", "on", "y"])
def test_is_true(value: object) -> None:
    assert is_true(value)


@pytest.mark.parametrize("value", [False, None, "false", "no", "", "1", 1, [], {"a": 1}])
def test_is_not_true(value: object) -> None:
    assert not is_true(value)


# --- Compose YAML dialect ----------------------------------------------------


def test_reset_removes_the_key_and_override_is_unwrapped() -> None:
    data = load_compose(
        'a: !reset [x]\nb: !override ["1:1"]\nc: !override {d: 5}\ne: !override 7\n'
    )
    assert data == {"b": ["1:1"], "c": {"d": 5}, "e": 7}


def test_base60_numbers_and_dates_stay_strings() -> None:
    assert load_compose("p: [22:22, 1:30.5]\nd: 2024-01-01\nn: 80\n") == {
        "p": ["22:22", "1:30.5"],
        "d": "2024-01-01",
        "n": 80,
    }


def test_duplicate_keys_are_rejected(tmp_path: Path) -> None:
    body = HARDENED_SERVICE + "    privileged: true\n    privileged: false\n"
    with pytest.raises(ValueError, match=r"duplicate key 'privileged' \(line 10"):
        analyze_file(write_compose(tmp_path, body))


def test_overriding_a_merged_key_is_not_a_duplicate() -> None:
    data = load_compose("x: &x {a: 1, b: 1}\ny: &y {b: 2, c: 2}\nz: {<<: [*x, *y], a: 3}\n")
    assert data["z"] == {"a": 3, "b": 1, "c": 2}


def test_later_documents_override_earlier_ones() -> None:
    data = load_compose(
        "services:\n"
        "  a: {privileged: true, ports: ['80:80'], volumes: ['/a:/a'], command: [x],"
        " environment: [A=1, B=2], user: root, init: true}\n"
        "---\n"
        "---\n"
        "services:\n"
        "  a: {privileged: false, ports: !override ['127.0.0.1:80:80'], volumes: ['/b:/b'],"
        " command: [y], environment: {A: 3}, user: !reset null, init: null}\n"
        "  b: {image: x}\n"
    )
    assert data["services"] == {
        "a": {
            "privileged": False,
            "ports": ["127.0.0.1:80:80"],
            "volumes": ["/a:/a", "/b:/b"],
            "command": ["y"],
            "environment": {"A": 3, "B": "2"},
            "init": True,
        },
        "b": {"image": "x"},
    }


# --- hostile input -----------------------------------------------------------


@pytest.mark.parametrize(
    "tag",
    [
        "!!python/object/apply:os.getcwd []",
        "!!python/name:os.getcwd",
        "!!python/tuple [1]",
        "!unknown x",
    ],
)
def test_object_and_unknown_tags_are_rejected(tag: str) -> None:
    with pytest.raises(ValueError, match="could not determine a constructor"):
        load_compose(f"a: {tag}\n")


@pytest.mark.parametrize(
    "value", ['!!int ""', '!!int "-"', '!!float ""', '!!bool "maybe"', '!!int "abc"', "!!int [1]"]
)
def test_malformed_tagged_values_are_value_errors(value: str) -> None:
    with pytest.raises(ValueError, match=r"invalid literal|Invalid YAML|could not convert"):
        load_compose(f"a: {value}\n")


def _aliased_levels(template: str, levels: int) -> str:
    lines = ["x0: &x0 {a: 1, b: 1}"]
    lines += [f"x{i}: &x{i} " + template.format(f"*x{i - 1}") for i in range(1, levels)]
    return "\n".join(lines) + "\n"


def test_merge_key_bomb_is_rejected() -> None:
    refs = ", ".join(["{0}"] * 9)
    with pytest.raises(ValueError, match="too many entries"):
        load_compose(_aliased_levels("{{<<: [" + refs + "]}}", 40))


def test_self_referential_merge_is_rejected() -> None:
    with pytest.raises(ValueError, match="nesting too deep"):
        load_compose("a: &a {<<: *a, b: 1}\n")


def test_multi_document_alias_bomb_does_not_expand() -> None:
    # Merging these naively would visit 9^40 pairs.
    refs = ", ".join(f"k{i}: {{0}}" for i in range(9))
    document = _aliased_levels("{{" + refs + "}}", 40)
    assert len(load_compose(document + "---\n" + document)) == 40


def test_many_documents_are_bounded() -> None:
    wide = "\n".join(f"k{i}: 1" for i in range(2000))
    with pytest.raises(ValueError, match="too many entries"):
        load_compose(wide + "\n---\na: 1" * 2000)


def test_recursive_alias_does_not_loop() -> None:
    data = load_compose("a: &a {b: *a, c: '${X:-1}'}\nl: &l [*l, x]\n")
    assert data["a"]["c"] == "1"


# --- extends -------------------------------------------------------------------


def test_extends_within_the_file_is_applied() -> None:
    data = load_compose(
        "services:\n"
        "  leaf:\n"
        "    extends: {service: mid}\n"
        "    read_only: false\n"
        "    ports: ['81:81']\n"
        "    volumes: ['/b:/t', {source: /c, target: /u}]\n"
        "    user: !reset null\n"
        "  mid: {extends: base, environment: {B: 2}}\n"
        "  base:\n"
        "    read_only: true\n"
        "    user: root\n"
        "    ports: ['80:80']\n"
        "    volumes: ['${A:-/a}:/t', '/a:/u', '/a:/v']\n"
        "    environment: [A=1]\n"
    )
    leaf = dict(data["services"]["leaf"])
    del leaf["extends"]
    assert leaf == {
        "read_only": False,
        "ports": ["80:80", "81:81"],
        "volumes": ["/a:/v", "/b:/t", {"source": "/c", "target": "/u"}],
        "environment": {"A": "1", "B": 2},
    }
    assert data["services"]["base"]["read_only"] is True
    assert list(data["services"]) == ["leaf", "mid", "base"]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("{a: {extends: a}}", "extends itself"),
        ("{a: {extends: b}, b: {extends: {service: a}}}", "extends itself"),
        ("{a: {extends: nope}}", "doesn't exist"),
    ],
)
def test_broken_extends_is_an_error(body: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        load_compose(f"services: {body}\n")

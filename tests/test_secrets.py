"""Which environment entries count as secrets (CG030 / CG031)."""

from __future__ import annotations

from pathlib import Path

import pytest

from composeguard.analyzer import analyze_file
from tests.helpers import HARDENED_SERVICE, write_compose

_TOKEN = "ghp_abcdefghijklmnopqrstuv"  # noqa: S105


def _rules(tmp_path: Path, entry: str) -> list[str]:
    body = HARDENED_SERVICE + f"    environment:\n      - '{entry}'\n"
    return [f.rule_id for f in analyze_file(write_compose(tmp_path, body))]


@pytest.mark.parametrize(
    "entry",
    [
        "DB_PASS=hunter2",
        "MYSQL_PWD=hunter2",
        "KEY_PASSPHRASE=hunter2",
        "TS_AUTHKEY=tskey-auth-x",
        "N8N_ENCRYPTION_KEY=abc",
        "APP_KEY=base64:abc",
        "AUTH_TOKEN=abc",
        "DB_PASSWORD=2024-01-01",
        "DB_PASSWORD=$$uperS3cret",
        "VAULT_SECRET_ID=abc",
    ],
)
def test_secret_keys(tmp_path: Path, entry: str) -> None:
    assert _rules(tmp_path, entry) == ["CG030"]


@pytest.mark.parametrize(
    "entry",
    [
        "MAX_TOKENS=4096",
        "TOKENIZER=gpt2",
        "ACCESS_TOKEN_EXPIRE_MINUTES=30",
        "PASSWORD_MIN_LENGTH=12",
        "OAUTH_TOKEN_URL=https://example.com/token",
        "AWS_SECRET_NAME=prod/db",
        "PASSWORD_RESET_ENABLED=maybe",
        "MYSQL_RANDOM_ROOT_PASSWORD=1",
        "FILE__PASSWORD=/run/secrets/pw",
        "BYPASS=x",
        "COMPASS_MODE=x",
        "PWD=/app",
        "ADMIN_PASSWORD=$$2b$$10$$abcdef",
        "ADMIN_PASSWORD=$ADMIN_PASSWORD",
    ],
)
def test_not_secrets(tmp_path: Path, entry: str) -> None:
    assert _rules(tmp_path, entry) == []


@pytest.mark.parametrize(
    "value",
    [
        f'"{_TOKEN}"',
        f"Bearer {_TOKEN}",
        f"https://{_TOKEN}@github.com/a/b",
        "Bearer eyJhbGci.eyJzdWIi.abc and more",
    ],
)
def test_token_inside_a_value(tmp_path: Path, value: str) -> None:
    assert _rules(tmp_path, f"X={value}") == ["CG031"]


def test_token_shape_inside_a_longer_word_is_ignored(tmp_path: Path) -> None:
    assert _rules(tmp_path, "X=my-task-sk-abcdefghij0123456789abcd") == []

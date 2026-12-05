"""Tests for strict policy, registry, and profile loaders.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

import pytest

from baysoz_grpcauth.config import load_policy, load_profiles, load_registry
from baysoz_grpcauth.errors import ConfigError, RegistryError
from baysoz_grpcauth.models import Effect, Precedence

FIXTURES = Path(__file__).parent / "fixtures"


def test_load_vulnerable_policy() -> None:
    policy = load_policy(str(FIXTURES / "policies" / "vulnerable.yaml"))
    assert policy.name == "cve-2026-33186-repro"
    assert policy.default is Effect.ALLOW
    assert policy.precedence is Precedence.DENY_OVERRIDES
    assert len(policy.rules) == 2
    assert policy.reference_decision("/admin.v1.AdminService/DeleteUser") is Effect.DENY
    assert policy.reference_decision("/health.v1.Health/Check") is Effect.ALLOW


def test_load_registry_deduplicates_and_ignores_comments() -> None:
    methods, source = load_registry(str(FIXTURES / "registries" / "admin.txt"))
    assert source.endswith("admin.txt")
    assert [method.path for method in methods] == [
        "/admin.v1.AdminService/DeleteUser",
        "/admin.v1.AdminService/RotateKey",
        "/health.v1.Health/Check",
    ]


def test_load_custom_profiles() -> None:
    profiles, source = load_profiles(str(FIXTURES / "profiles" / "lab.yaml"))
    assert source.endswith("lab.yaml")
    assert len(profiles) == 1
    profile = profiles[0]
    assert profile.id == "lab-raw-normalizer"
    assert profile.exposure.value == "raw"
    assert profile.percent_decode is True
    assert profile.source == str(FIXTURES / "profiles" / "lab.yaml")


def test_unknown_policy_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "version: 1\n"
        "default: deny\n"
        "precedence: deny-overrides\n"
        "bogus: true\n"
        "rules:\n"
        "  - id: deny-a\n"
        "    effect: deny\n"
        "    methods: [exact:/a.B/C]\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="unknown key"):
        load_policy(str(path))


def test_duplicate_rule_id_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "version: 1\n"
        "default: deny\n"
        "precedence: deny-overrides\n"
        "rules:\n"
        "  - id: same\n"
        "    effect: deny\n"
        "    methods: [exact:/a.B/C]\n"
        "  - id: same\n"
        "    effect: allow\n"
        "    methods: [exact:/a.B/D]\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="duplicate rule id"):
        load_policy(str(path))


def test_rule_cannot_have_methods_and_match(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "version: 1\n"
        "default: deny\n"
        "precedence: deny-overrides\n"
        "rules:\n"
        "  - id: mixed\n"
        "    effect: deny\n"
        "    methods: [exact:/a.B/C]\n"
        "    match: {kind: exact, value: /a.B/C}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="either 'methods' or 'match'"):
        load_policy(str(path))


def test_invalid_matcher_kind_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "version: 1\n"
        "default: deny\n"
        "precedence: deny-overrides\n"
        "rules:\n"
        "  - id: bad\n"
        "    effect: deny\n"
        "    match: {kind: regex, value: '.*'}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="match.kind"):
        load_policy(str(path))


def test_invalid_yaml_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("version: [unterminated\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_policy(str(path))


def test_missing_registry_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "registry.txt"
    path.write_text("# Baysöz Labs <baysozlabs@proton.me>\n", encoding="utf-8")
    with pytest.raises(RegistryError, match="no methods"):
        load_registry(str(path))


def test_invalid_registry_line_reports_line_number(tmp_path: Path) -> None:
    path = tmp_path / "registry.txt"
    path.write_text(
        "# Baysöz Labs <baysozlabs@proton.me>\n"
        "/valid.Service/Call\n"
        "not-a-path\n",
        encoding="utf-8",
    )
    with pytest.raises(RegistryError, match=":3:"):
        load_registry(str(path))


def test_invalid_profile_exposure_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "profiles.yaml"
    path.write_text(
        "version: 1\n"
        "profiles:\n"
        "  - id: bad\n"
        "    exposure: everything\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="exposure"):
        load_profiles(str(path))

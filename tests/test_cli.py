"""End-to-end CLI tests for the Baysöz Labs gRPC authorization oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_grpcauth.cli import main

from .helpers import FIXTURES

POLICY = str(FIXTURES / "policies" / "vulnerable.yaml")
SAFE_POLICY = str(FIXTURES / "policies" / "safe.yaml")
REGISTRY = str(FIXTURES / "registries" / "admin.txt")
ADMIN_ONLY = str(FIXTURES / "registries" / "admin-only.txt")
PROFILES = str(FIXTURES / "profiles" / "lab.yaml")


def test_version_attributes_baysoz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "baysoz-grpcauth 1.0.0" in output
    assert "Baysöz Labs <baysozlabs@proton.me>" in output


def test_help_attributes_baysoz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "Baysöz Labs <baysozlabs@proton.me>" in output
    assert "scan" in output
    assert "rules" in output


def test_scan_json_reports_bypass(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "scan",
            "--policy",
            POLICY,
            "--registry",
            REGISTRY,
            "--profile",
            "grpc-go-pre-1.79.3",
            "--format",
            "json",
            "--fail-on",
            "critical",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["critical"] >= 1
    assert any(
        finding["rule_id"] == "GAC001" for finding in payload["findings"]
    )


def test_scan_safe_configuration_is_clean(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "scan",
            "--policy",
            SAFE_POLICY,
            "--registry",
            ADMIN_ONLY,
            "--profile",
            "grpc-go-strict",
        ]
    )
    assert code == 0
    assert "No conformance findings." in capsys.readouterr().out


def test_scan_sarif_to_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "report.sarif"
    code = main(
        [
            "scan",
            "--policy",
            POLICY,
            "--registry",
            REGISTRY,
            "--profile",
            "grpc-go-pre-1.79.3",
            "--format",
            "sarif",
            "--output",
            str(output),
        ]
    )
    assert code == 1
    assert capsys.readouterr().out == ""
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"]


def test_custom_profiles_are_loaded(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "scan",
            "--policy",
            POLICY,
            "--registry",
            REGISTRY,
            "--profiles",
            PROFILES,
            "--profile",
            "lab-raw-normalizer",
            "--format",
            "json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["profiles"]["ids"] == ["lab-raw-normalizer"]
    assert any(finding["adapter"] == "lab-raw-normalizer" for finding in payload["findings"])


def test_rules_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "GAC001" in output
    assert "Baysöz Labs <baysozlabs@proton.me>" in output


def test_profiles_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profiles", "--profiles", PROFILES]) == 0
    output = capsys.readouterr().out
    assert "grpc-go-pre-1.79.3" in output
    assert "lab-raw-normalizer" in output
    assert "Baysöz Labs <baysozlabs@proton.me>" in output


def test_invalid_policy_returns_config_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy = tmp_path / "bad.yaml"
    policy.write_text(
        "version: 1\n"
        "default: deny\n"
        "precedence: deny-overrides\n"
        "typo: true\n"
        "rules:\n"
        "  - id: deny-a\n"
        "    effect: deny\n"
        "    methods: [exact:/a.B/C]\n",
        encoding="utf-8",
    )
    code = main(["scan", "--policy", str(policy), "--registry", REGISTRY])
    assert code == 2
    assert "unknown key" in capsys.readouterr().err


def test_unknown_profile_returns_config_error(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "scan",
            "--policy",
            POLICY,
            "--registry",
            REGISTRY,
            "--profile",
            "does-not-exist",
        ]
    )
    assert code == 2
    assert "unknown profile" in capsys.readouterr().err


def test_custom_profile_id_collision_is_rejected(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    profiles = tmp_path / "collision.yaml"
    profiles.write_text(
        "version: 1\n"
        "profiles:\n"
        "  - id: grpc-go-strict\n"
        "    description: collides\n",
        encoding="utf-8",
    )
    code = main(
        [
            "scan",
            "--policy",
            POLICY,
            "--registry",
            REGISTRY,
            "--profiles",
            str(profiles),
        ]
    )
    assert code == 2
    assert "collides with a built-in profile" in capsys.readouterr().err


def test_missing_registry_returns_error(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "scan",
            "--policy",
            POLICY,
            "--registry",
            str(FIXTURES / "registries" / "missing.txt"),
        ]
    )
    assert code == 2
    assert "cannot read" in capsys.readouterr().err

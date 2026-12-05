"""Tests for the differential authorization analyzer.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

from baysoz_grpcauth.adapters import BUILTIN_PROFILE_MAP
from baysoz_grpcauth.config import load_policy, load_registry
from baysoz_grpcauth.engine import analyze

from .helpers import analyze_fixture

FIXTURES = Path(__file__).parent / "fixtures"


def test_cve_2026_33186_bypass_is_detected() -> None:
    result = analyze_fixture("vulnerable.yaml", "admin.txt", ["grpc-go-pre-1.79.3"])
    findings = [
        finding
        for finding in result.findings
        if finding.rule_id == "GAC001"
        and finding.method == "/admin.v1.AdminService/DeleteUser"
        and finding.adapter == "grpc-go-pre-1.79.3"
    ]
    assert findings
    assert findings[0].severity == "critical"
    assert findings[0].witness == "admin.v1.AdminService/DeleteUser"
    assert findings[0].intended == "deny"
    assert findings[0].effective == "allow"


def test_strict_profile_has_no_canonicalization_bypass() -> None:
    result = analyze_fixture("vulnerable.yaml", "admin.txt", ["grpc-go-strict"])
    assert not any(
        finding.rule_id == "GAC001" and finding.adapter == "grpc-go-strict"
        for finding in result.findings
    )


def test_routing_collision_is_detected_for_registered_case_variant(tmp_path: Path) -> None:
    registry_path = tmp_path / "case-collision.txt"
    registry_path.write_text(
        "/admin.v1.AdminService/DeleteUser\n"
        "/ADMIN.V1.ADMINSERVICE/DELETEUSER\n",
        encoding="utf-8",
    )
    policy = load_policy(str(FIXTURES / "policies" / "safe.yaml"))
    methods, registry_source = load_registry(str(registry_path))
    result = analyze(
        policy,
        methods,
        (BUILTIN_PROFILE_MAP["grpc-go-strict"],),
        profiles_source="builtin:baysoz-grpcauth/profiles",
        registry_source=registry_source,
    )
    collisions = [finding for finding in result.findings if finding.rule_id == "GAC003"]
    assert collisions
    assert any(finding.transformation in {"lowercase", "uppercase"} for finding in collisions)
    assert all(finding.severity == "high" for finding in collisions)


def test_precedence_bypass_is_detected() -> None:
    result = analyze_fixture("precedence.yaml", "admin-only.txt", ["grpc-go-strict"])
    findings = [
        finding
        for finding in result.findings
        if finding.rule_id == "GAC002"
        and finding.method == "/admin.v1.AdminService/DeleteUser"
    ]
    assert findings
    assert findings[0].severity == "critical"
    assert findings[0].intended == "deny"
    assert findings[0].effective == "allow"


def test_overblock_is_detected() -> None:
    result = analyze_fixture("safe.yaml", "admin.txt", ["grpc-go-pre-1.79.3"])
    findings = [
        finding
        for finding in result.findings
        if finding.rule_id == "GAC005"
        and finding.method == "/health.v1.Health/Check"
    ]
    assert findings
    assert findings[0].severity == "medium"
    assert findings[0].intended == "allow"
    assert findings[0].effective == "deny"


def test_dead_deny_rule_is_detected(tmp_path: Path) -> None:
    policy_path = tmp_path / "stale.yaml"
    policy_path.write_text(
        "version: 1\n"
        "name: stale-deny\n"
        "default: deny\n"
        "precedence: deny-overrides\n"
        "rules:\n"
        "  - id: deny-stale\n"
        "    effect: deny\n"
        "    methods: [exact:/stale.Service/Call]\n",
        encoding="utf-8",
    )
    policy = load_policy(str(policy_path))
    methods, registry_source = load_registry(str(FIXTURES / "registries" / "admin.txt"))
    result = analyze(
        policy,
        methods,
        (BUILTIN_PROFILE_MAP["grpc-go-strict"],),
        profiles_source="builtin:baysoz-grpcauth/profiles",
        registry_source=registry_source,
    )
    findings = [finding for finding in result.findings if finding.rule_id == "GAC006"]
    assert findings
    assert findings[0].witness == "deny-stale"


def test_analysis_is_deterministic() -> None:
    first = analyze_fixture("vulnerable.yaml", "admin.txt", None)
    second = analyze_fixture("vulnerable.yaml", "admin.txt", None)
    assert first.findings == second.findings
    assert first.summary() == second.summary()
    assert first.profile_ids == second.profile_ids
    assert first.reference_model == "deny-overrides"


def test_summary_matches_findings() -> None:
    result = analyze_fixture("vulnerable.yaml", "admin.txt", None)
    summary = result.summary()
    assert sum(summary.values()) == len(result.findings)
    assert set(summary) == {"critical", "high", "medium", "low", "note"}

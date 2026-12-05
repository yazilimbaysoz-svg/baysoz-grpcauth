"""Tests for text, JSON, SARIF, and exit-code rendering.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json

from baysoz_grpcauth.render import exit_code, render_json, render_sarif, render_text

from .helpers import analyze_fixture


def test_text_report_contains_attribution_and_witness() -> None:
    result = analyze_fixture("vulnerable.yaml", "admin.txt", ["grpc-go-pre-1.79.3"])
    report = render_text(result)
    assert "Baysöz Labs <baysozlabs@proton.me>" in report
    assert "GAC001" in report
    assert "admin.v1.AdminService/DeleteUser" in report
    assert "findings:" in report


def test_json_report_is_valid_and_deterministic() -> None:
    result = analyze_fixture("vulnerable.yaml", "admin.txt", ["grpc-go-pre-1.79.3"])
    first = render_json(result)
    second = render_json(result)
    assert first == second
    payload = json.loads(first)
    assert payload["tool"]["name"] == "baysoz-grpcauth"
    assert payload["tool"]["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert payload["policy"]["reference_model"] == "deny-overrides"
    assert payload["registry"]["methods"] == 3
    assert payload["findings"]
    assert sum(payload["summary"].values()) == len(payload["findings"])


def test_sarif_report_is_valid() -> None:
    result = analyze_fixture("vulnerable.yaml", "admin.txt", ["grpc-go-pre-1.79.3"])
    payload = json.loads(render_sarif(result))
    assert payload["version"] == "2.1.0"
    assert payload["$schema"].endswith("sarif-2.1.0.json")
    run = payload["runs"][0]
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["properties"]["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert run["results"]
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert "GAC001" in rule_ids
    for sarif_result in run["results"]:
        assert sarif_result["ruleId"] in rule_ids
        assert sarif_result["level"] in {"error", "warning", "note"}
        assert sarif_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_sarif_empty_result_is_valid() -> None:
    result = analyze_fixture("safe.yaml", "admin-only.txt", ["grpc-go-strict"])
    payload = json.loads(render_sarif(result))
    run = payload["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


def test_exit_code_thresholds() -> None:
    critical = analyze_fixture("vulnerable.yaml", "admin.txt", ["grpc-go-pre-1.79.3"])
    assert exit_code(critical, "critical") == 1
    assert exit_code(critical, "high") == 1
    assert exit_code(critical, "none") == 0

    low_only = analyze_fixture(
        "vulnerable.yaml",
        "admin.txt",
        ["lenient-proxy-canonical-authz"],
    )
    assert all(finding.severity == "low" for finding in low_only.findings)
    assert exit_code(low_only, "high") == 0
    assert exit_code(low_only, "low") == 1


def test_clean_result_text() -> None:
    result = analyze_fixture("safe.yaml", "admin-only.txt", ["grpc-go-strict"])
    report = render_text(result)
    assert "No conformance findings." in report
    assert "Baysöz Labs <baysozlabs@proton.me>" in report

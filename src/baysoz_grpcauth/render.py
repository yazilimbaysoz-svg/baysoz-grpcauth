"""Text, JSON, and SARIF renderers for the Baysöz Labs gRPC authz oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from dataclasses import asdict

from . import ATTRIBUTION, PROJECT_URL, __version__
from .models import AnalysisResult, Finding
from .rules import SARIF_LEVEL, SECURITY_SEVERITY, SEVERITY_RANK, get_rule, rule_catalog

TOOL_NAME = "baysoz-grpcauth"


def _finding_to_dict(finding: Finding) -> dict[str, object]:
    return asdict(finding)


def render_text(result: AnalysisResult) -> str:
    """Render a stable, human-readable report."""
    summary = result.summary()
    lines = [
        f"{TOOL_NAME} {__version__} — {ATTRIBUTION}",
        f"policy={result.policy_name} source={result.policy_source}",
        f"registry={result.registry_source} methods={result.method_count}",
        f"profiles={','.join(result.profile_ids)}",
        f"reference={result.reference_model}",
        (
            "summary: "
            f"critical={summary['critical']} high={summary['high']} medium={summary['medium']} "
            f"low={summary['low']} note={summary['note']}"
        ),
    ]
    if not result.findings:
        lines.append("No conformance findings.")
    else:
        lines.append("findings:")
        for finding in result.findings:
            lines.extend(
                [
                    f"  [{finding.severity.upper()}] {finding.rule_id} {finding.title}",
                    f"    method={finding.method} adapter={finding.adapter}",
                    f"    witness={finding.witness!r} transform={finding.transformation}",
                    f"    intended={finding.intended} effective={finding.effective}",
                    f"    {finding.message}",
                ]
            )
    lines.append(f"Reported by {ATTRIBUTION} — {PROJECT_URL}")
    return "\n".join(lines) + "\n"


def render_json(result: AnalysisResult) -> str:
    """Render a deterministic machine-readable report."""
    payload = {
        "tool": {
            "name": TOOL_NAME,
            "version": __version__,
            "attribution": ATTRIBUTION,
            "url": PROJECT_URL,
        },
        "policy": {
            "name": result.policy_name,
            "source": result.policy_source,
            "reference_model": result.reference_model,
        },
        "registry": {
            "source": result.registry_source,
            "methods": result.method_count,
        },
        "profiles": {
            "source": result.profiles_source,
            "ids": list(result.profile_ids),
        },
        "summary": result.summary(),
        "findings": [_finding_to_dict(finding) for finding in result.findings],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def render_sarif(result: AnalysisResult) -> str:
    """Render SARIF 2.1.0 with stable ordering."""
    used_ids = {finding.rule_id for finding in result.findings}
    ordered_ids = [rule.id for rule in rule_catalog() if rule.id in used_ids]
    rule_index = {rule_id: index for index, rule_id in enumerate(ordered_ids)}

    sarif_rules: list[dict[str, object]] = []
    for rule_id in ordered_ids:
        rule = get_rule(rule_id)
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.slug,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "helpUri": f"{PROJECT_URL}#{rule.slug}",
                "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
                "properties": {
                    "security-severity": SECURITY_SEVERITY[rule.severity],
                    "tags": ["security", "grpc", "authorization", "canonicalization"],
                },
            }
        )

    results: list[dict[str, object]] = []
    for finding in result.findings:
        rule = get_rule(finding.rule_id)
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index[finding.rule_id],
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.location_uri},
                            "region": {"startLine": finding.location_line},
                        }
                    }
                ],
                "properties": {
                    "method": finding.method,
                    "adapter": finding.adapter,
                    "witness": finding.witness,
                    "transformation": finding.transformation,
                    "intended": finding.intended,
                    "effective": finding.effective,
                    "severity": finding.severity,
                    "ruleTitle": rule.title,
                },
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": PROJECT_URL,
                        "organization": "Baysöz Labs",
                        "rules": sarif_rules,
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "results": results,
                "properties": {
                    "attribution": ATTRIBUTION,
                    "policy": result.policy_name,
                    "referenceModel": result.reference_model,
                    "summary": result.summary(),
                },
            }
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def exit_code(result: AnalysisResult, fail_on: str) -> int:
    """Return 1 when any finding meets or exceeds the fail threshold."""
    if fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[fail_on]
    failing = any(
        SEVERITY_RANK[finding.severity] >= threshold for finding in result.findings
    )
    return 1 if failing else 0

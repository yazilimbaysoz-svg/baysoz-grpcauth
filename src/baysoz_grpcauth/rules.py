"""Rule catalog and severity policy for the Baysöz Labs gRPC authz oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "note": 0,
}

SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "note": "note",
}

SECURITY_SEVERITY: dict[str, str] = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "note": "0.0",
}


@dataclass(frozen=True)
class RuleDefinition:
    """Static metadata for one finding class."""

    id: str
    slug: str
    title: str
    severity: str
    description: str


_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        id="GAC001",
        slug="canonicalization-bypass",
        title="Authorization bypass through method-path canonicalization",
        severity="critical",
        description=(
            "A non-canonical request spelling is routed to a protected gRPC method while the "
            "authorization layer evaluates a different string, so an explicit deny fails to "
            "match and the fallback decision allows the request."
        ),
    ),
    RuleDefinition(
        id="GAC002",
        slug="precedence-bypass",
        title="Deny rule defeated by policy precedence",
        severity="critical",
        description=(
            "The policy's configured precedence lets an allow rule override an explicit deny "
            "for the canonical method path. The deny-dominant reference model requires deny to "
            "win."
        ),
    ),
    RuleDefinition(
        id="GAC003",
        slug="routing-collision",
        title="Non-canonical path routed to a different method",
        severity="high",
        description=(
            "The routing pipeline resolves a raw non-canonical path to a method other than the "
            "method whose canonical spelling generated the witness. This is a routing-confusion "
            "primitive that can cross authorization boundaries."
        ),
    ),
    RuleDefinition(
        id="GAC004",
        slug="noncanonical-acceptance",
        title="Non-canonical method path accepted without a decision change",
        severity="low",
        description=(
            "The pipeline accepts a spelling that is not canonical but still reaches the same "
            "decision. This is not an immediate bypass, but it enlarges the parser differential "
            "surface and should be justified explicitly."
        ),
    ),
    RuleDefinition(
        id="GAC005",
        slug="overblock",
        title="Canonical allow becomes an effective deny",
        severity="medium",
        description=(
            "A method that the deny-dominant reference model allows is denied by the effective "
            "pipeline. This is an availability regression and evidence of parser disagreement."
        ),
    ),
    RuleDefinition(
        id="GAC006",
        slug="dead-deny-rule",
        title="Deny rule matches no registered method or witness",
        severity="low",
        description=(
            "A deny rule is unreachable for every registered canonical method and every "
            "adversarial witness. Stale deny rules create false confidence in coverage."
        ),
    ),
)

RULE_MAP: dict[str, RuleDefinition] = {rule.id: rule for rule in _RULES}


def get_rule(rule_id: str) -> RuleDefinition:
    """Return the rule definition for ``rule_id``."""
    return RULE_MAP[rule_id]


def rule_catalog() -> tuple[RuleDefinition, ...]:
    """Return the full catalog in stable document order."""
    return _RULES

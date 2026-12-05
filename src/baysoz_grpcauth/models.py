"""Core immutable data model for the Baysöz Labs gRPC authorization oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from .matching import glob_match


class Effect(StrEnum):
    """Authorization decision or rule effect."""

    ALLOW = "allow"
    DENY = "deny"


class Precedence(StrEnum):
    """Supported rule precedence models."""

    DENY_OVERRIDES = "deny-overrides"
    ALLOW_OVERRIDES = "allow-overrides"
    FIRST_MATCH = "first-match"


class Exposure(StrEnum):
    """What an adapter hands to the authorization layer."""

    RAW = "raw"
    NORMALIZED = "normalized"
    CANONICAL = "canonical"


class MatcherKind(StrEnum):
    """Supported matcher types. Arbitrary regex is intentionally excluded."""

    EXACT = "exact"
    PREFIX = "prefix"
    SUFFIX = "suffix"
    GLOB = "glob"


@dataclass(frozen=True)
class CanonicalMethod:
    """A spec-canonical gRPC method path."""

    service: str
    method: str
    path: str


@dataclass(frozen=True)
class Variant:
    """An adversarial spelling of a canonical method path."""

    name: str
    raw_path: str


@dataclass(frozen=True)
class Matcher:
    """A single bounded matcher."""

    kind: MatcherKind
    value: str

    def matches(self, candidate: str) -> bool:
        """Return whether ``candidate`` matches this matcher."""
        if self.kind is MatcherKind.EXACT:
            return candidate == self.value
        if self.kind is MatcherKind.PREFIX:
            return candidate.startswith(self.value)
        if self.kind is MatcherKind.SUFFIX:
            return candidate.endswith(self.value)
        return glob_match(self.value, candidate)


@dataclass(frozen=True)
class Rule:
    """An authorization rule with one or more alternative matchers."""

    id: str
    effect: Effect
    matchers: tuple[Matcher, ...]
    line: int = 1

    def matches(self, candidate: str) -> bool:
        """Return whether any matcher in the rule matches ``candidate``."""
        return any(matcher.matches(candidate) for matcher in self.matchers)


@dataclass(frozen=True)
class Policy:
    """A loaded authorization policy."""

    name: str
    default: Effect
    precedence: Precedence
    rules: tuple[Rule, ...]
    source: str

    def matching_rules(self, candidate: str) -> tuple[Rule, ...]:
        """Return every rule that matches ``candidate`` in document order."""
        return tuple(rule for rule in self.rules if rule.matches(candidate))

    def evaluate(self, candidate: str) -> Effect:
        """Evaluate the policy using its configured precedence model."""
        matched = self.matching_rules(candidate)
        if self.precedence is Precedence.FIRST_MATCH:
            return matched[0].effect if matched else self.default
        if self.precedence is Precedence.ALLOW_OVERRIDES:
            if any(rule.effect is Effect.ALLOW for rule in matched):
                return Effect.ALLOW
            if any(rule.effect is Effect.DENY for rule in matched):
                return Effect.DENY
            return self.default
        if any(rule.effect is Effect.DENY for rule in matched):
            return Effect.DENY
        if any(rule.effect is Effect.ALLOW for rule in matched):
            return Effect.ALLOW
        return self.default

    def reference_decision(self, canonical_path: str) -> Effect:
        """Deny-dominant reference semantics used to judge the policy.

        Security intent is modelled as: an explicit deny always wins; otherwise
        an explicit allow wins; otherwise the default applies. This makes
        precedence-model mistakes and canonicalization gaps visible.
        """
        matched = self.matching_rules(canonical_path)
        if any(rule.effect is Effect.DENY for rule in matched):
            return Effect.DENY
        if any(rule.effect is Effect.ALLOW for rule in matched):
            return Effect.ALLOW
        return self.default


@dataclass(frozen=True)
class Route:
    """The result of routing a raw ``:path`` through an adapter profile."""

    target_method: str
    normalized_path: str
    exposed_value: str
    transformations: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    """A deterministic, witness-bearing conformance finding."""

    rule_id: str
    severity: str
    title: str
    message: str
    method: str
    adapter: str
    witness: str
    transformation: str
    intended: str
    effective: str
    location_uri: str
    location_line: int = 1

    def key(self) -> tuple[str, str, str, str, str]:
        """Stable deduplication and ordering key."""
        return (
            self.rule_id,
            self.method,
            self.adapter,
            self.witness,
            self.transformation,
        )


@dataclass(frozen=True)
class AnalysisResult:
    """Complete, deterministic scan result."""

    policy_name: str
    policy_source: str
    registry_source: str
    profiles_source: str
    method_count: int
    profile_ids: tuple[str, ...]
    reference_model: str
    findings: tuple[Finding, ...]

    def summary(self) -> dict[str, int]:
        """Count findings by severity in a stable order."""
        counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "note": 0,
        }
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    @property
    def has_findings(self) -> bool:
        """Return whether the scan produced any finding."""
        return bool(self.findings)

"""Deterministic differential analyzer for gRPC method-path authorization.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .adapters import AdapterProfile
from .canon import variants
from .models import AnalysisResult, CanonicalMethod, Effect, Finding, Policy
from .rules import SEVERITY_RANK, get_rule


def _finding(
    rule_id: str,
    *,
    method: str,
    adapter: str,
    witness: str,
    transformation: str,
    intended: Effect,
    effective: Effect,
    message: str,
    location_uri: str,
) -> Finding:
    rule = get_rule(rule_id)
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        title=rule.title,
        message=message,
        method=method,
        adapter=adapter,
        witness=witness,
        transformation=transformation,
        intended=intended.value,
        effective=effective.value,
        location_uri=location_uri,
    )


def analyze(
    policy: Policy,
    methods: tuple[CanonicalMethod, ...],
    profiles: tuple[AdapterProfile, ...],
    *,
    profiles_source: str,
    registry_source: str,
) -> AnalysisResult:
    """Run every adapter/profile pair across the adversarial corpus.

    The reference model is deny-dominant: an explicit deny always wins. This is
    the security intent used to detect both precedence mistakes and
    canonicalization gaps.
    """
    known_methods = {method.path.lower(): method.path for method in methods}
    registered_methods = {method.path for method in methods}
    findings: list[Finding] = []
    seen: set[tuple[str, ...]] = set()

    def add(finding: Finding) -> None:
        key = (*finding.key(), finding.intended, finding.effective)
        if key in seen:
            return
        seen.add(key)
        findings.append(finding)

    for method in methods:
        reference = policy.reference_decision(method.path)
        configured = policy.evaluate(method.path)
        if reference is Effect.DENY and configured is Effect.ALLOW:
            add(
                _finding(
                    "GAC002",
                    method=method.path,
                    adapter="policy",
                    witness=method.path,
                    transformation="canonical",
                    intended=reference,
                    effective=configured,
                    message=(
                        f"Policy '{policy.name}' evaluates canonical method {method.path} to "
                        f"allow under '{policy.precedence.value}' even though a deny rule "
                        "matches it."
                    ),
                    location_uri=policy.source,
                )
            )

        for profile in profiles:
            for variant in variants(method):
                route = profile.route(variant.raw_path, known_methods)
                if route is None:
                    continue

                effective = policy.evaluate(route.exposed_value)

                if route.target_method != method.path:
                    if route.target_method in registered_methods:
                        add(
                            _finding(
                                "GAC003",
                                method=method.path,
                                adapter=profile.id,
                                witness=variant.raw_path,
                                transformation=variant.name,
                                intended=reference,
                                effective=effective,
                                message=(
                                    f"Adapter '{profile.id}' routes witness {variant.raw_path!r} "
                                    f"to registered method {route.target_method}, not "
                                    f"{method.path}."
                                ),
                                location_uri=profile.source,
                            )
                        )
                    continue

                if (
                    reference is Effect.DENY
                    and configured is Effect.DENY
                    and effective is Effect.ALLOW
                ):
                    add(
                        _finding(
                            "GAC001",
                            method=method.path,
                            adapter=profile.id,
                            witness=variant.raw_path,
                            transformation=variant.name,
                            intended=reference,
                            effective=effective,
                            message=(
                                f"Adapter '{profile.id}' routes {variant.raw_path!r} to protected "
                                f"method {method.path} but authorization evaluated "
                                f"{route.exposed_value!r}, so the deny rule did not match."
                            ),
                            location_uri=profile.source,
                        )
                    )
                elif reference is Effect.ALLOW and effective is Effect.DENY:
                    add(
                        _finding(
                            "GAC005",
                            method=method.path,
                            adapter=profile.id,
                            witness=variant.raw_path,
                            transformation=variant.name,
                            intended=reference,
                            effective=effective,
                            message=(
                                f"Adapter '{profile.id}' denies a canonical-allowed method for "
                                f"witness {variant.raw_path!r} because authorization evaluated "
                                f"{route.exposed_value!r}."
                            ),
                            location_uri=profile.source,
                        )
                    )
                elif (
                    variant.raw_path != method.path
                    and route.normalized_path == method.path
                    and effective is configured
                ):
                    add(
                        _finding(
                            "GAC004",
                            method=method.path,
                            adapter=profile.id,
                            witness=variant.raw_path,
                            transformation=variant.name,
                            intended=reference,
                            effective=effective,
                            message=(
                                f"Adapter '{profile.id}' accepts non-canonical witness "
                                f"{variant.raw_path!r} for {method.path} without changing the "
                                "authorization decision."
                            ),
                            location_uri=profile.source,
                        )
                    )

    all_candidates: set[str] = set()
    for method in methods:
        all_candidates.add(method.path)
        for variant in variants(method):
            all_candidates.add(variant.raw_path)

    for rule in policy.rules:
        if rule.effect is not Effect.DENY:
            continue
        if any(rule.matches(candidate) for candidate in all_candidates):
            continue
        add(
            _finding(
                "GAC006",
                method="*",
                adapter="policy",
                witness=rule.id,
                transformation="unreachable",
                intended=Effect.DENY,
                effective=policy.default,
                message=(
                    f"Deny rule '{rule.id}' matches no registered canonical method and no "
                    "adversarial witness."
                ),
                location_uri=policy.source,
            )
        )

    findings.sort(
        key=lambda item: (
            -SEVERITY_RANK[item.severity],
            item.rule_id,
            item.method,
            item.adapter,
            item.witness,
            item.transformation,
        )
    )

    return AnalysisResult(
        policy_name=policy.name,
        policy_source=policy.source,
        registry_source=registry_source,
        profiles_source=profiles_source,
        method_count=len(methods),
        profile_ids=tuple(profile.id for profile in profiles),
        reference_model="deny-overrides",
        findings=tuple(findings),
    )

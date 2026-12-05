"""Shared test helpers for the Baysöz Labs gRPC authorization oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

from baysoz_grpcauth.adapters import BUILTIN_PROFILE_MAP
from baysoz_grpcauth.config import load_policy, load_registry
from baysoz_grpcauth.engine import analyze
from baysoz_grpcauth.models import AnalysisResult

FIXTURES = Path(__file__).parent / "fixtures"


def analyze_fixture(
    policy_name: str,
    registry_name: str,
    profile_ids: list[str] | None,
) -> AnalysisResult:
    """Analyze a fixture policy and registry with selected built-in profiles."""
    policy = load_policy(str(FIXTURES / "policies" / policy_name))
    methods, registry_source = load_registry(str(FIXTURES / "registries" / registry_name))
    if profile_ids:
        profiles = tuple(BUILTIN_PROFILE_MAP[profile_id] for profile_id in profile_ids)
        profiles_source = "builtin:baysoz-grpcauth/profiles"
    else:
        profiles = tuple(BUILTIN_PROFILE_MAP.values())
        profiles_source = "builtin:baysoz-grpcauth/profiles"
    return analyze(
        policy,
        methods,
        profiles,
        profiles_source=profiles_source,
        registry_source=registry_source,
    )

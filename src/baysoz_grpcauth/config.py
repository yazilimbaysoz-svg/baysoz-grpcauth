"""Strict loaders for policies, profiles, and method registries.

Every loader is deny-by-default for schema drift: unknown keys are rejected so
typos cannot silently weaken a security gate.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .adapters import AdapterProfile
from .canon import parse_canonical
from .errors import CanonicalPathError, ConfigError, RegistryError
from .models import CanonicalMethod, Effect, Matcher, MatcherKind, Policy, Precedence, Rule

_MAX_RULES = 512
_MAX_MATCHERS_PER_RULE = 256
_MAX_METHODS = 5000
_MAX_PROFILES = 64
_MAX_PATTERN = 1024

_POLICY_KEYS = frozenset(
    {"version", "name", "description", "attribution", "default", "precedence", "rules"}
)
_RULE_KEYS = frozenset({"id", "effect", "methods", "match"})
_MATCH_KEYS = frozenset({"kind", "value"})
_PROFILE_DOC_KEYS = frozenset({"version", "profiles", "attribution"})
_PROFILE_KEYS = frozenset(
    {
        "id",
        "description",
        "tolerate_missing_leading_slash",
        "strip_query",
        "strip_fragment",
        "percent_decode",
        "collapse_duplicate_slashes",
        "remove_dot_segments",
        "trim_trailing_slash",
        "lowercase",
        "backslash_as_separator",
        "case_insensitive_registry",
        "reject_control_chars",
        "exposure",
    }
)
_BOOLEAN_PROFILE_KEYS = (
    "tolerate_missing_leading_slash",
    "strip_query",
    "strip_fragment",
    "percent_decode",
    "collapse_duplicate_slashes",
    "remove_dot_segments",
    "trim_trailing_slash",
    "lowercase",
    "backslash_as_separator",
    "case_insensitive_registry",
    "reject_control_chars",
)


def _load_yaml(path: str) -> dict[str, Any]:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    if payload is None:
        raise ConfigError(f"{path} is empty")
    if not isinstance(payload, dict):
        raise ConfigError(f"{path} must contain a mapping at the top level")
    return payload


def _reject_unknown_keys(payload: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s): {', '.join(unknown)}")


def _require_version(payload: dict[str, Any], where: str) -> None:
    version = payload.get("version")
    if version not in (1, "1"):
        raise ConfigError(f"{where}: version must be 1")


def _valid_rule_id(value: str) -> bool:
    if not value or len(value) > 64:
        return False
    first = value[0]
    if not (first.isascii() and (first.isalnum() or first == "_")):
        return False
    return all(char.isascii() and (char.isalnum() or char in "_.-") for char in value)


def _parse_matcher_string(value: str, where: str) -> Matcher:
    if not value or len(value) > _MAX_PATTERN:
        raise ConfigError(f"{where}: matcher must be 1..{_MAX_PATTERN} characters")
    for kind in (MatcherKind.EXACT, MatcherKind.PREFIX, MatcherKind.SUFFIX, MatcherKind.GLOB):
        prefix = f"{kind.value}:"
        if value.startswith(prefix):
            pattern = value[len(prefix) :]
            if not pattern:
                raise ConfigError(f"{where}: matcher pattern is empty")
            return Matcher(kind=kind, value=pattern)
    return Matcher(kind=MatcherKind.EXACT, value=value)


def _parse_matcher_mapping(payload: Any, where: str) -> Matcher:
    if not isinstance(payload, dict):
        raise ConfigError(f"{where}: match must be a mapping")
    _reject_unknown_keys(payload, _MATCH_KEYS, where)
    kind = payload.get("kind")
    value = payload.get("value")
    if not isinstance(kind, str) or kind not in {item.value for item in MatcherKind}:
        raise ConfigError(f"{where}: match.kind must be one of exact, prefix, suffix, glob")
    if not isinstance(value, str) or not value or len(value) > _MAX_PATTERN:
        raise ConfigError(f"{where}: match.value must be a non-empty string")
    return Matcher(kind=MatcherKind(kind), value=value)


def _parse_rule(payload: Any, index: int, source: str) -> Rule:
    where = f"{source}: rules[{index}]"
    if not isinstance(payload, dict):
        raise ConfigError(f"{where}: rule must be a mapping")
    _reject_unknown_keys(payload, _RULE_KEYS, where)

    rule_id = payload.get("id")
    if not isinstance(rule_id, str) or not _valid_rule_id(rule_id):
        raise ConfigError(f"{where}: id must match [A-Za-z0-9_][A-Za-z0-9_.-]{{0,63}}")

    effect_raw = payload.get("effect")
    if effect_raw not in (Effect.ALLOW.value, Effect.DENY.value):
        raise ConfigError(f"{where}: effect must be 'allow' or 'deny'")
    effect = Effect(effect_raw)

    raw_methods = payload.get("methods")
    raw_match = payload.get("match")
    if raw_methods is not None and raw_match is not None:
        raise ConfigError(f"{where}: use either 'methods' or 'match', not both")
    if raw_methods is None and raw_match is None:
        raise ConfigError(f"{where}: one of 'methods' or 'match' is required")

    matchers: list[Matcher] = []
    if raw_methods is not None:
        if not isinstance(raw_methods, list) or not raw_methods:
            raise ConfigError(f"{where}: methods must be a non-empty list")
        if len(raw_methods) > _MAX_MATCHERS_PER_RULE:
            raise ConfigError(f"{where}: at most {_MAX_MATCHERS_PER_RULE} matchers are allowed")
        for matcher_index, item in enumerate(raw_methods):
            if not isinstance(item, str):
                raise ConfigError(f"{where}: methods[{matcher_index}] must be a string")
            matchers.append(_parse_matcher_string(item, f"{where}: methods[{matcher_index}]"))
    else:
        matchers.append(_parse_matcher_mapping(raw_match, f"{where}: match"))

    return Rule(id=rule_id, effect=effect, matchers=tuple(matchers))


def load_policy(path: str) -> Policy:
    """Load and validate an authorization policy."""
    payload = _load_yaml(path)
    _reject_unknown_keys(payload, _POLICY_KEYS, path)
    _require_version(payload, path)

    name = payload.get("name")
    if name is None:
        name = Path(path).stem
    if not isinstance(name, str) or not name.strip() or len(name) > 128:
        raise ConfigError(f"{path}: name must be a non-empty string of at most 128 characters")

    default_raw = payload.get("default")
    if default_raw not in (Effect.ALLOW.value, Effect.DENY.value):
        raise ConfigError(f"{path}: default must be 'allow' or 'deny'")

    precedence_raw = payload.get("precedence")
    if precedence_raw not in {item.value for item in Precedence}:
        raise ConfigError(
            f"{path}: precedence must be one of deny-overrides, allow-overrides, first-match"
        )

    rules_raw = payload.get("rules")
    if not isinstance(rules_raw, list) or not rules_raw:
        raise ConfigError(f"{path}: rules must be a non-empty list")
    if len(rules_raw) > _MAX_RULES:
        raise ConfigError(f"{path}: at most {_MAX_RULES} rules are allowed")

    rules = tuple(_parse_rule(item, index, path) for index, item in enumerate(rules_raw))
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise ConfigError(f"{path}: duplicate rule id: {rule.id}")
        seen.add(rule.id)

    return Policy(
        name=name.strip(),
        default=Effect(default_raw),
        precedence=Precedence(precedence_raw),
        rules=rules,
        source=path,
    )


def load_registry(path: str) -> tuple[tuple[CanonicalMethod, ...], str]:
    """Load canonical method paths, one per line, with ``#`` comments allowed."""
    source = Path(path)
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RegistryError(f"cannot read {path}: {exc}") from exc

    methods: list[CanonicalMethod] = []
    seen: set[str] = set()
    for line_number, line in enumerate(lines, start=1):
        candidate = line.split("#", 1)[0].strip()
        if not candidate:
            continue
        try:
            method = parse_canonical(candidate)
        except CanonicalPathError as exc:
            raise RegistryError(f"{path}:{line_number}: {exc}") from exc
        if method.path in seen:
            continue
        seen.add(method.path)
        methods.append(method)
        if len(methods) > _MAX_METHODS:
            raise RegistryError(f"{path}: at most {_MAX_METHODS} methods are allowed")

    if not methods:
        raise RegistryError(f"{path}: registry contains no methods")
    return tuple(methods), path


def _parse_profile(payload: Any, index: int, source: str) -> AdapterProfile:
    where = f"{source}: profiles[{index}]"
    if not isinstance(payload, dict):
        raise ConfigError(f"{where}: profile must be a mapping")
    _reject_unknown_keys(payload, _PROFILE_KEYS, where)

    profile_id = payload.get("id")
    if not isinstance(profile_id, str) or not _valid_rule_id(profile_id):
        raise ConfigError(f"{where}: id must match [A-Za-z0-9_][A-Za-z0-9_.-]{{0,63}}")

    description = payload.get("description", "")
    if not isinstance(description, str) or len(description) > 512:
        raise ConfigError(f"{where}: description must be a string of at most 512 characters")

    exposure_raw = payload.get("exposure", "canonical")
    if exposure_raw not in {"raw", "normalized", "canonical"}:
        raise ConfigError(f"{where}: exposure must be raw, normalized, or canonical")

    flags: dict[str, bool] = {}
    for key in _BOOLEAN_PROFILE_KEYS:
        raw = payload.get(key)
        if raw is None:
            continue
        if not isinstance(raw, bool):
            raise ConfigError(f"{where}: {key} must be a boolean")
        flags[key] = raw

    from .models import Exposure

    return AdapterProfile(
        id=profile_id,
        description=description,
        exposure=Exposure(exposure_raw),
        source=source,
        **flags,
    )


def load_profiles(path: str) -> tuple[tuple[AdapterProfile, ...], str]:
    """Load custom adapter profiles."""
    payload = _load_yaml(path)
    _reject_unknown_keys(payload, _PROFILE_DOC_KEYS, path)
    _require_version(payload, path)

    profiles_raw = payload.get("profiles")
    if not isinstance(profiles_raw, list) or not profiles_raw:
        raise ConfigError(f"{path}: profiles must be a non-empty list")
    if len(profiles_raw) > _MAX_PROFILES:
        raise ConfigError(f"{path}: at most {_MAX_PROFILES} profiles are allowed")

    profiles = tuple(
        _parse_profile(item, index, path) for index, item in enumerate(profiles_raw)
    )
    seen: set[str] = set()
    for profile in profiles:
        if profile.id in seen:
            raise ConfigError(f"{path}: duplicate profile id: {profile.id}")
        seen.add(profile.id)
    return profiles, path

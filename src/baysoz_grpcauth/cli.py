"""Command-line interface for the Baysöz Labs gRPC authorization oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import ATTRIBUTION, PROJECT_URL, __version__
from .adapters import BUILTIN_PROFILE_MAP, BUILTIN_PROFILES, AdapterProfile
from .config import load_policy, load_profiles, load_registry
from .engine import analyze
from .errors import BaysozGrpcAuthError, ConfigError
from .render import exit_code, render_json, render_sarif, render_text
from .rules import rule_catalog

TOOL_NAME = "baysoz-grpcauth"
_BUILTIN_SOURCE = "builtin:baysoz-grpcauth/profiles"


def _version_string() -> str:
    return f"{TOOL_NAME} {__version__} — {ATTRIBUTION} — {PROJECT_URL}"


def _epilog() -> str:
    return (
        f"Maintained by {ATTRIBUTION}.\n"
        "Offline, deterministic, no network calls, no local LLM, no services.\n"
        f"Documentation: {PROJECT_URL}"
    )


def _add_common_epilog(parser: argparse.ArgumentParser) -> None:
    parser.epilog = _epilog()
    parser.formatter_class = argparse.RawDescriptionHelpFormatter


def build_parser() -> argparse.ArgumentParser:
    """Build the full CLI parser."""
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Offline gRPC method-path canonicalization and authorization-policy bypass oracle "
            f"by {ATTRIBUTION}."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=_epilog(),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=_version_string(),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="analyze a policy, registry, and adapter profiles",
        description=(
            "Generate adversarial gRPC method-path spellings and compare the routed method "
            "against the value exposed to authorization."
        ),
    )
    scan.add_argument("--policy", required=True, help="authorization policy YAML")
    scan.add_argument("--registry", required=True, help="canonical methods, one per line")
    scan.add_argument("--profiles", help="optional custom adapter profiles YAML")
    scan.add_argument(
        "--profile",
        action="append",
        dest="selected_profiles",
        metavar="ID",
        help="run only this profile id (repeatable); defaults to every loaded profile",
    )
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="report format (default: text)",
    )
    scan.add_argument("--output", help="write the report to a file instead of stdout")
    scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "note", "none"),
        default="high",
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    _add_common_epilog(scan)

    rules = subparsers.add_parser(
        "rules",
        help="print the rule catalog",
        description="Print every finding rule and its severity.",
    )
    _add_common_epilog(rules)

    profiles = subparsers.add_parser(
        "profiles",
        help="print built-in and optional custom adapter profiles",
        description="Print adapter profiles that model routing and authorization exposure.",
    )
    profiles.add_argument("--profiles", help="optional custom adapter profiles YAML")
    _add_common_epilog(profiles)

    return parser


def _resolve_profiles(
    custom: tuple[AdapterProfile, ...],
    custom_source: str | None,
    selected: list[str] | None,
) -> tuple[tuple[AdapterProfile, ...], str]:
    combined: dict[str, AdapterProfile] = dict(BUILTIN_PROFILE_MAP)
    for profile in custom:
        if profile.id in combined:
            raise ConfigError(
                f"{custom_source}: profile id '{profile.id}' collides with a built-in profile"
            )
        combined[profile.id] = profile

    if selected:
        chosen: list[AdapterProfile] = []
        chosen_ids: set[str] = set()
        for profile_id in selected:
            if profile_id in chosen_ids:
                continue
            if profile_id not in combined:
                raise ConfigError(f"unknown profile id: {profile_id}")
            chosen.append(combined[profile_id])
            chosen_ids.add(profile_id)
        profiles = tuple(chosen)
    else:
        profiles = tuple(combined.values())

    if custom_source:
        return profiles, custom_source
    return profiles, _BUILTIN_SOURCE


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _run_scan(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    methods, registry_source = load_registry(args.registry)

    custom: tuple[AdapterProfile, ...] = ()
    custom_source: str | None = None
    if args.profiles:
        custom, custom_source = load_profiles(args.profiles)

    profiles, profiles_source = _resolve_profiles(
        custom,
        custom_source,
        args.selected_profiles,
    )

    result = analyze(
        policy,
        methods,
        profiles,
        profiles_source=profiles_source,
        registry_source=registry_source,
    )

    if args.format == "json":
        report = render_json(result)
    elif args.format == "sarif":
        report = render_sarif(result)
    else:
        report = render_text(result)

    _emit(report, args.output)
    return exit_code(result, args.fail_on)


def _run_rules() -> int:
    lines = [f"{TOOL_NAME} {__version__} — {ATTRIBUTION}", "rule catalog:"]
    for rule in rule_catalog():
        lines.append(f"  {rule.id}  [{rule.severity}]  {rule.slug}")
        lines.append(f"    {rule.title}")
        lines.append(f"    {rule.description}")
    lines.append(f"Maintained by {ATTRIBUTION}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _run_profiles(path: str | None) -> int:
    custom: tuple[AdapterProfile, ...] = ()
    if path:
        custom, _ = load_profiles(path)
    profiles = (*BUILTIN_PROFILES, *custom)
    lines = [f"{TOOL_NAME} {__version__} — {ATTRIBUTION}", "adapter profiles:"]
    for profile in profiles:
        lines.append(
            f"  {profile.id}  exposure={profile.exposure.value}  source={profile.source}"
        )
        lines.append(f"    {profile.description}")
    lines.append(f"Maintained by {ATTRIBUTION}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "rules":
            _run_rules()
            return 0
        if args.command == "profiles":
            _run_profiles(args.profiles)
            return 0
    except BaysozGrpcAuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.error(f"unknown command: {args.command}")
    return 2

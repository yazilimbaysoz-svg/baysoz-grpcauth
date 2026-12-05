"""Server and proxy adapter profiles that model routing vs. authz exposure.

The central bug class this project targets is a mismatch between the value an
edge routes on and the value handed to the authorization layer. Each profile
declares both behaviors so the analyzer can find witnesses where a request is
routed to a protected method but judged against a different string.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass

from .canon import collapse_slashes, decode_percent, parse_canonical, remove_dot_segments
from .errors import CanonicalPathError
from .models import Exposure, Route


@dataclass(frozen=True)
class AdapterProfile:
    """A deterministic model of one routing and authorization pipeline."""

    id: str
    description: str
    tolerate_missing_leading_slash: bool = False
    strip_query: bool = False
    strip_fragment: bool = False
    percent_decode: bool = False
    collapse_duplicate_slashes: bool = False
    remove_dot_segments: bool = False
    trim_trailing_slash: bool = False
    lowercase: bool = False
    backslash_as_separator: bool = False
    case_insensitive_registry: bool = False
    reject_control_chars: bool = True
    exposure: Exposure = Exposure.CANONICAL
    source: str = "builtin:baysoz-grpcauth/profiles"

    def route(self, raw: str, known_methods: dict[str, str] | None = None) -> Route | None:
        """Route ``raw`` or return ``None`` when the pipeline rejects it."""
        transformations: list[str] = []
        value = raw

        if self.reject_control_chars and any(
            ord(char) < 0x20 or ord(char) == 0x7F for char in value
        ):
            return None

        if self.backslash_as_separator and "\\" in value:
            value = value.replace("\\", "/")
            transformations.append("backslash-to-slash")

        if self.strip_fragment and "#" in value:
            value = value.split("#", 1)[0]
            transformations.append("strip-fragment")

        if self.strip_query and "?" in value:
            value = value.split("?", 1)[0]
            transformations.append("strip-query")

        if "?" in value or "#" in value:
            return None

        if self.percent_decode and "%" in value:
            decoded = decode_percent(value)
            if decoded != value:
                value = decoded
                transformations.append("percent-decode")

        if self.collapse_duplicate_slashes:
            collapsed = collapse_slashes(value)
            if collapsed != value:
                value = collapsed
                transformations.append("collapse-slashes")

        if self.remove_dot_segments:
            dedotted = remove_dot_segments(value)
            if dedotted != value:
                value = dedotted
                transformations.append("remove-dot-segments")

        if self.lowercase:
            lowered = value.lower()
            if lowered != value:
                value = lowered
                transformations.append("lowercase")

        if self.trim_trailing_slash and value.endswith("/") and len(value) > 1:
            value = value[:-1]
            transformations.append("trim-trailing-slash")

        if self.tolerate_missing_leading_slash and not value.startswith("/"):
            value = "/" + value
            transformations.append("prepend-leading-slash")

        try:
            parsed = parse_canonical(value)
        except CanonicalPathError:
            return None

        target = parsed.path
        if self.case_insensitive_registry and known_methods:
            target = known_methods.get(target.lower(), target)

        if self.exposure is Exposure.RAW:
            exposed = raw
        elif self.exposure is Exposure.NORMALIZED:
            exposed = value
        else:
            exposed = target

        return Route(
            target_method=target,
            normalized_path=value,
            exposed_value=exposed,
            transformations=tuple(transformations),
        )


BUILTIN_PROFILES: tuple[AdapterProfile, ...] = (
    AdapterProfile(
        id="grpc-go-strict",
        description="Strict spec routing; rejects every non-canonical spelling and exposes canon.",
        exposure=Exposure.CANONICAL,
    ),
    AdapterProfile(
        id="grpc-go-pre-1.79.3",
        description=(
            "Models CVE-2026-33186: accepts a missing leading slash and exposes the raw path "
            "to authorization."
        ),
        tolerate_missing_leading_slash=True,
        exposure=Exposure.RAW,
    ),
    AdapterProfile(
        id="edge-normalizing-raw-authz",
        description=(
            "Normalizing edge proxy that still forwards the original raw path to authorization."
        ),
        strip_query=True,
        strip_fragment=True,
        percent_decode=True,
        collapse_duplicate_slashes=True,
        remove_dot_segments=True,
        trim_trailing_slash=True,
        exposure=Exposure.RAW,
    ),
    AdapterProfile(
        id="lenient-proxy-canonical-authz",
        description=(
            "Tolerant proxy that normalizes and exposes the canonical value to authorization."
        ),
        strip_query=True,
        strip_fragment=True,
        percent_decode=True,
        collapse_duplicate_slashes=True,
        remove_dot_segments=True,
        trim_trailing_slash=True,
        tolerate_missing_leading_slash=True,
        exposure=Exposure.CANONICAL,
    ),
    AdapterProfile(
        id="casefold-proxy-raw-authz",
        description=(
            "Case-insensitive registry lookup that exposes the raw pre-fold path to authorization."
        ),
        lowercase=True,
        case_insensitive_registry=True,
        exposure=Exposure.RAW,
    ),
    AdapterProfile(
        id="backslash-proxy-raw-authz",
        description="Proxy that treats backslash as a separator while exposing the raw path.",
        backslash_as_separator=True,
        exposure=Exposure.RAW,
    ),
)

BUILTIN_PROFILE_MAP: dict[str, AdapterProfile] = {
    profile.id: profile for profile in BUILTIN_PROFILES
}

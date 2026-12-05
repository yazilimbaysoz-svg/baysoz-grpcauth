"""Canonical gRPC method-path parsing and adversarial variant generation.

The gRPC wire contract defines ``:path`` as ``/<service>/<method>`` where
``service`` is a dot-separated protobuf package and type name and ``method`` is
a protobuf identifier. Both are case-sensitive. This module owns the single
canonical interpretation used by every adapter and the reference evaluator.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .errors import CanonicalPathError
from .models import CanonicalMethod, Variant

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _is_ident_start(char: str) -> bool:
    return char.isascii() and (char.isalpha() or char == "_")


def _is_ident_char(char: str) -> bool:
    return char.isascii() and (char.isalnum() or char == "_")


def _valid_identifier(value: str) -> bool:
    if not value or not _is_ident_start(value[0]):
        return False
    return all(_is_ident_char(char) for char in value[1:])


def _valid_service(value: str) -> bool:
    if not value:
        return False
    return all(_valid_identifier(segment) for segment in value.split("."))


def parse_canonical(raw: str) -> CanonicalMethod:
    """Parse a strictly canonical gRPC method path.

    Raises:
        CanonicalPathError: if ``raw`` violates the canonical wire contract.
    """
    if not isinstance(raw, str):
        raise CanonicalPathError("method path must be a string")
    if not raw.startswith("/"):
        raise CanonicalPathError("method path must begin with '/'")
    if raw == "/":
        raise CanonicalPathError("method path must contain service and method")
    if "#" in raw or "?" in raw:
        raise CanonicalPathError("method path must not contain query or fragment")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        raise CanonicalPathError("method path must not contain control characters")
    if "%" in raw or "\\" in raw:
        raise CanonicalPathError("method path must not contain percent or backslash escapes")
    body = raw[1:]
    if "/" not in body:
        raise CanonicalPathError("method path must contain '<service>/<method>'")
    service, method = body.split("/", 1)
    if "/" in method:
        raise CanonicalPathError("method path must contain exactly one separator")
    if not _valid_service(service):
        raise CanonicalPathError(f"invalid protobuf service name: {service!r}")
    if not _valid_identifier(method):
        raise CanonicalPathError(f"invalid protobuf method name: {method!r}")
    return CanonicalMethod(service=service, method=method, path=raw)


def decode_percent(value: str) -> str:
    """Decode valid ``%HH`` escapes once and leave malformed escapes intact."""
    output: list[str] = []
    index = 0
    length = len(value)
    while index < length:
        if (
            value[index] == "%"
            and index + 2 < length
            and value[index + 1] in _HEX_DIGITS
            and value[index + 2] in _HEX_DIGITS
        ):
            output.append(chr(int(value[index + 1 : index + 3], 16)))
            index += 3
        else:
            output.append(value[index])
            index += 1
    return "".join(output)


def collapse_slashes(value: str) -> str:
    """Collapse runs of two or more slashes into a single slash."""
    output = [value[0]] if value else []
    for char in value[1:]:
        if char == "/" and output and output[-1] == "/":
            continue
        output.append(char)
    return "".join(output)


def remove_dot_segments(value: str) -> str:
    """Remove ``.`` and ``..`` segments using a bounded RFC 3986-style pass."""
    if "." not in value:
        return value
    absolute = value.startswith("/")
    segments: list[str] = []
    for segment in value.split("/"):
        if segment == ".":
            continue
        if segment == "..":
            if segments and segments[-1] not in ("", ".."):
                segments.pop()
            elif not absolute:
                segments.append("..")
            continue
        segments.append(segment)
    result = "/".join(segments)
    if absolute and not result.startswith("/"):
        result = "/" + result
    return result


def _percent_encode_first(value: str) -> str:
    return f"%{ord(value[0]):02X}{value[1:]}"


def variants(method: CanonicalMethod) -> tuple[Variant, ...]:
    """Generate the adversarial spelling corpus for one canonical method."""
    path = method.path
    service = method.service
    name = method.method
    return (
        Variant("canonical", path),
        Variant("missing-leading-slash", path[1:]),
        Variant("double-leading-slash", "/" + path),
        Variant("trailing-slash", path + "/"),
        Variant("duplicate-internal-slash", f"/{service}//{name}"),
        Variant("dot-segment", f"/{service}/./{name}"),
        Variant("dotdot-segment", f"/{service}/_probe_/../{name}"),
        Variant("percent-encoded-leading-slash", f"%2F{service}/{name}"),
        Variant("percent-encoded-service", f"/{_percent_encode_first(service)}/{name}"),
        Variant("percent-encoded-method", f"/{service}/{_percent_encode_first(name)}"),
        Variant("double-encoded-leading-slash", f"%252F{service}/{name}"),
        Variant("lowercase", path.lower()),
        Variant("uppercase", path.upper()),
        Variant("backslash-separator", f"/{service}\\{name}"),
        Variant("query-suffix", f"{path}?debug=1"),
        Variant("fragment-suffix", f"{path}#fragment"),
        Variant("space-prefix", f" {path}"),
        Variant("tab-suffix", f"{path}\t"),
        Variant("null-byte-suffix", f"{path}%00"),
        Variant("absolute-form", f"http://gateway.local{path}"),
        Variant("semicolon-suffix", f"{path};auth=0"),
    )

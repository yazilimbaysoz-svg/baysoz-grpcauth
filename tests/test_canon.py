"""Tests for canonical parsing and adversarial variants.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import pytest

from baysoz_grpcauth.canon import (
    collapse_slashes,
    decode_percent,
    parse_canonical,
    remove_dot_segments,
    variants,
)
from baysoz_grpcauth.errors import CanonicalPathError


def test_parse_canonical_valid() -> None:
    method = parse_canonical("/admin.v1.AdminService/DeleteUser")
    assert method.service == "admin.v1.AdminService"
    assert method.method == "DeleteUser"
    assert method.path == "/admin.v1.AdminService/DeleteUser"


@pytest.mark.parametrize(
    "raw",
    [
        "admin.v1.AdminService/DeleteUser",
        "",
        "/",
        "//admin.v1.AdminService/DeleteUser",
        "/admin.v1.AdminService//DeleteUser",
        "/admin.v1.AdminService/DeleteUser/",
        "/admin.v1.AdminService/DeleteUser/extra",
        "/admin.v1.AdminService/DeleteUser?x=1",
        "/admin.v1.AdminService/DeleteUser#frag",
        "/%61dmin.v1.AdminService/DeleteUser",
        "/admin.v1.AdminService/Delete\\User",
        "/1admin.v1.AdminService/DeleteUser",
        "/admin..AdminService/DeleteUser",
        "/admin.v1.AdminService/1DeleteUser",
        "/admin.v1.AdminService/DeleteUser\t",
    ],
)
def test_parse_canonical_rejects_noncanonical(raw: str) -> None:
    with pytest.raises(CanonicalPathError):
        parse_canonical(raw)


def test_variants_cover_canonicalization_classes() -> None:
    method = parse_canonical("/admin.v1.AdminService/DeleteUser")
    generated = {variant.name: variant.raw_path for variant in variants(method)}
    assert generated["canonical"] == method.path
    assert generated["missing-leading-slash"] == "admin.v1.AdminService/DeleteUser"
    assert generated["double-leading-slash"].startswith("//")
    assert generated["percent-encoded-leading-slash"].startswith("%2F")
    assert generated["backslash-separator"].endswith("\\DeleteUser")
    assert "?" in generated["query-suffix"]
    assert "#" in generated["fragment-suffix"]
    assert len(generated) >= 20


def test_decode_percent_once() -> None:
    assert decode_percent("%2Fadmin") == "/admin"
    assert decode_percent("%252Fadmin") == "%2Fadmin"
    assert decode_percent("%zz") == "%zz"
    assert decode_percent("plain") == "plain"


def test_collapse_slashes() -> None:
    assert collapse_slashes("/a//b///c") == "/a/b/c"
    assert collapse_slashes("//a") == "/a"
    assert collapse_slashes("a") == "a"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/a/./b", "/a/b"),
        ("/a/x/../b", "/a/b"),
        ("/a/../../b", "/b"),
        ("/a/b/..", "/a"),
        ("a/x/../b", "a/b"),
    ],
)
def test_remove_dot_segments(raw: str, expected: str) -> None:
    assert remove_dot_segments(raw) == expected

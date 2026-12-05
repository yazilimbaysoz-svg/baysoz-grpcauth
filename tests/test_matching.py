"""Tests for bounded matching primitives.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_grpcauth.matching import glob_match
from baysoz_grpcauth.models import Matcher, MatcherKind


def test_exact_prefix_suffix() -> None:
    assert Matcher(MatcherKind.EXACT, "/a.B/C").matches("/a.B/C")
    assert not Matcher(MatcherKind.EXACT, "/a.B/C").matches("/a.B/D")
    assert Matcher(MatcherKind.PREFIX, "/a.B/").matches("/a.B/C")
    assert Matcher(MatcherKind.SUFFIX, "/C").matches("/a.B/C")
    assert not Matcher(MatcherKind.SUFFIX, "/D").matches("/a.B/C")


def test_glob_semantics() -> None:
    assert glob_match("/admin/*/Delete*", "/admin/v1/DeleteUser")
    assert glob_match("*", "")
    assert glob_match("a?c", "abc")
    assert not glob_match("a?c", "ac")
    assert glob_match("a.b", "a.b")
    assert not glob_match("a.b", "axb")


def test_glob_is_not_regex() -> None:
    assert not glob_match("[a-z]+", "abc")


def test_glob_resists_pathological_backtracking() -> None:
    pattern = "a*" * 40 + "b"
    value = "a" * 2000
    assert glob_match(pattern, value) is False

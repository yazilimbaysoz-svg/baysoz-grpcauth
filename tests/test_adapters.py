"""Tests for routing and authorization-exposure adapter profiles.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_grpcauth.adapters import (
    BUILTIN_PROFILE_MAP,
    BUILTIN_PROFILES,
    AdapterProfile,
)
from baysoz_grpcauth.models import Exposure

METHOD = "/admin.v1.AdminService/DeleteUser"
KNOWN = {METHOD.lower(): METHOD}


def test_builtin_profile_set_is_complete() -> None:
    assert len(BUILTIN_PROFILES) == 6
    assert "grpc-go-pre-1.79.3" in BUILTIN_PROFILE_MAP
    assert "grpc-go-strict" in BUILTIN_PROFILE_MAP


def test_strict_profile_rejects_noncanonical() -> None:
    profile = BUILTIN_PROFILE_MAP["grpc-go-strict"]
    assert profile.route(METHOD) is not None
    assert profile.route("admin.v1.AdminService/DeleteUser") is None
    assert profile.route(METHOD + "/") is None
    assert profile.route("/admin.v1.AdminService/%44eleteUser") is None


def test_lenient_profile_models_cve_2026_33186() -> None:
    profile = BUILTIN_PROFILE_MAP["grpc-go-pre-1.79.3"]
    route = profile.route("admin.v1.AdminService/DeleteUser")
    assert route is not None
    assert route.target_method == METHOD
    assert route.exposed_value == "admin.v1.AdminService/DeleteUser"
    assert "prepend-leading-slash" in route.transformations


def test_normalizing_edge_exposes_raw_path() -> None:
    profile = BUILTIN_PROFILE_MAP["edge-normalizing-raw-authz"]
    route = profile.route("%2Fadmin.v1.AdminService//DeleteUser/?debug=1")
    assert route is not None
    assert route.target_method == METHOD
    assert route.exposed_value == "%2Fadmin.v1.AdminService//DeleteUser/?debug=1"
    assert route.normalized_path == METHOD


def test_casefold_profile_uses_registry_identity() -> None:
    profile = BUILTIN_PROFILE_MAP["casefold-proxy-raw-authz"]
    route = profile.route("/admin.v1.adminservice/deleteuser", KNOWN)
    assert route is not None
    assert route.target_method == METHOD
    assert route.exposed_value == "/admin.v1.adminservice/deleteuser"


def test_backslash_profile_routes_separator() -> None:
    profile = BUILTIN_PROFILE_MAP["backslash-proxy-raw-authz"]
    route = profile.route("/admin.v1.AdminService\\DeleteUser")
    assert route is not None
    assert route.target_method == METHOD
    assert route.exposed_value == "/admin.v1.AdminService\\DeleteUser"


def test_query_and_fragment_policy() -> None:
    strict = AdapterProfile(id="strict", description="strict")
    assert strict.route(METHOD + "?x=1") is None
    assert strict.route(METHOD + "#frag") is None
    stripping = AdapterProfile(
        id="stripping",
        description="stripping",
        strip_query=True,
        strip_fragment=True,
    )
    assert stripping.route(METHOD + "?x=1#frag") is not None


def test_control_characters_are_rejected() -> None:
    profile = AdapterProfile(id="control", description="control", reject_control_chars=True)
    assert profile.route(METHOD + "\t") is None
    tolerant = AdapterProfile(
        id="control-tolerant",
        description="control-tolerant",
        reject_control_chars=False,
    )
    assert tolerant.route(METHOD + "\t") is None


def test_normalized_exposure_value() -> None:
    profile = AdapterProfile(
        id="normalized",
        description="normalized",
        strip_query=True,
        exposure=Exposure.NORMALIZED,
    )
    route = profile.route(METHOD + "?x=1")
    assert route is not None
    assert route.exposed_value == METHOD

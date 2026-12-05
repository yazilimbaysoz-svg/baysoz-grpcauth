"""Typed errors for the Baysöz Labs gRPC authorization oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations


class BaysozGrpcAuthError(Exception):
    """Base class for expected, operator-facing failures."""


class ConfigError(BaysozGrpcAuthError):
    """Raised when a policy, registry, or profile document is invalid."""


class CanonicalPathError(ValueError):
    """Raised when a string is not a canonical gRPC method path."""


class RegistryError(BaysozGrpcAuthError):
    """Raised when a method registry cannot be parsed."""

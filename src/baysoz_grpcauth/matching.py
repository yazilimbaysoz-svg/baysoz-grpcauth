"""ReDoS-resistant matching primitives.

Only exact, prefix, suffix, and bounded glob matchers are supported. Arbitrary
regular expressions are deliberately excluded so attacker-controlled method
paths cannot trigger catastrophic backtracking.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations


def glob_match(pattern: str, value: str) -> bool:
    """Match ``value`` against ``pattern`` using ``*`` and ``?``.

    The implementation is an iterative dynamic program with O(len(pattern) *
    len(value)) time and O(len(value)) space. It never compiles a regular
    expression, which removes the ReDoS class of failure from policy matching.
    """
    previous = [False] * (len(value) + 1)
    previous[0] = True
    for char in pattern:
        current = [False] * (len(value) + 1)
        if char == "*":
            current[0] = previous[0]
            for index in range(1, len(value) + 1):
                current[index] = previous[index] or current[index - 1]
        elif char == "?":
            for index in range(1, len(value) + 1):
                current[index] = previous[index - 1]
        else:
            for index in range(1, len(value) + 1):
                current[index] = previous[index - 1] and value[index - 1] == char
        previous = current
    return previous[len(value)]

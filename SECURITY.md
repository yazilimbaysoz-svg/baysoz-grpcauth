# Security Policy

**Baysöz Labs** · [baysozlabs@proton.me](mailto:baysozlabs@proton.me)

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- affected version,
- a minimal policy, registry, and profile if applicable,
- the observed output and expected output,
- impact assessment.

Do not open a public issue for an undisclosed vulnerability. We aim to
acknowledge reports within 72 hours and to provide a remediation timeline within
7 days.

## Security model

`baysoz-grpcauth` is an offline static analyzer for security policy. It is not a
runtime enforcement point and must not be deployed as the only authorization
control.

The tool assumes:

- Policy, registry, and profile files are trusted inputs authored by the
  operator.
- The objective is to find disagreements before deployment.
- A finding is evidence for review, not proof of exploitability in a specific
  deployment.

## Built-in defenses

- No network access, no subprocesses, no sockets.
- `yaml.safe_load` only; unknown configuration keys are rejected.
- No `eval`, `exec`, `pickle`, or plugin loading.
- No arbitrary regular expressions. The glob matcher is an iterative dynamic
  program with bounded time and space. This avoids ReDoS from user patterns and
  from attacker-shaped method paths.
- Resource caps on rules, matchers, methods, profiles, and pattern length.
- Deterministic output with no timestamps, secrets, or environment leakage.
- Typed errors and explicit exit codes: 0 clean, 1 findings above threshold, 2
  configuration or IO error.

## Supply chain

- Python 3.13+.
- One runtime dependency: PyYAML.
- CI runs tests, Ruff (`E,F,W,S,B`), and Semgrep (`p/default`).
- Dependencies are installed with `uv` from PyPI.

## Out of scope

- Live gRPC traffic interception.
- Protobuf descriptor parsing in v1.0.0.
- Generated exploit payloads.
- Runtime agent or sidecar deployment.

## Disclosure

We coordinate disclosure with reporters. Credit is given unless anonymity is
requested. This project follows a 90-day disclosure window by default.

Maintained by Baysöz Labs <baysozlabs@proton.me>.

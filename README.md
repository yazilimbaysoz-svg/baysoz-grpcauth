# baysoz-grpcauth

**Offline gRPC method-path canonicalization and authorization-policy bypass oracle.**

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-grpcauth/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-grpcauth/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/report-SARIF%202.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Offline oracle](https://img.shields.io/badge/security-offline%20oracle-critical.svg)](SECURITY.md)
[![Baysöz Labs](https://img.shields.io/badge/Bays%C3%B6z%20Labs-baysozlabs%40proton.me-0b7285.svg)](mailto:baysozlabs@proton.me)

**Baysöz Labs** · [baysozlabs@proton.me](mailto:baysozlabs@proton.me) · <https://github.com/yazilimbaysoz-svg/baysoz-grpcauth>

`baysoz-grpcauth` finds authorization bypasses caused by **parser differentials**
between the component that routes a gRPC request and the component that
authorizes it. It reproduces the `CVE-2026-33186` pattern, where a request with
`admin.v1.AdminService/DeleteUser` (no leading slash) was routed to the protected
method while the authorization layer evaluated the raw string and missed a deny
rule for `/admin.v1.AdminService/DeleteUser`.

No network. No services. No local LLM. Deterministic text, JSON, and SARIF.

## Why this exists

A policy can be correct and still be bypassed when the router and the
authorization interceptor disagree about the method identity.

- `CVE-2026-33186` / `GHSA-p77j-4mvh-x3m3` — CVSS 9.1 authorization bypass in
  `google.golang.org/grpc < v1.79.3`, via a missing leading slash.
- Proxies can normalize percent escapes, duplicate slashes, dot segments, case,
  backslashes, and trailing slashes while forwarding a different value to authz.
- Allow-overrides or first-match precedence can silently defeat an explicit deny.
- Existing tests usually exercise only canonical method names.

See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for live GitHub signals
and the competitive analysis.

## Install

```bash
uv venv --python 3.13
uv pip install -e .
uv run baysoz-grpcauth --version
```

Or with pip:

```bash
python -m pip install baysoz-grpcauth
```

Requires Python 3.13+ and PyYAML.

## Quickstart

Three inputs:

1. `policy.yaml` — authorization rules and precedence.
2. `methods.txt` — canonical methods, one per line.
3. Optional `profiles.yaml` — custom routing/exposure profiles. Six built-in
   profiles are always available.

```bash
uv run baysoz-grpcauth scan \
  --policy examples/policy.yaml \
  --registry examples/methods.txt \
  --profile grpc-go-pre-1.79.3 \
  --format text \
  --fail-on critical
```

`examples/policy.yaml` intentionally reproduces the CVE-2026-33186 pattern: an
explicit deny for admin mutations plus a permissive fallback.

### Real CLI output

```text
baysoz-grpcauth 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
policy=cve-2026-33186-repro source=examples/policy.yaml
registry=examples/methods.txt methods=3
profiles=grpc-go-pre-1.79.3
reference=deny-overrides
summary: critical=2 high=0 medium=0 low=1 note=0
findings:
  [CRITICAL] GAC001 Authorization bypass through method-path canonicalization
    method=/admin.v1.AdminService/DeleteUser adapter=grpc-go-pre-1.79.3
    witness='admin.v1.AdminService/DeleteUser' transform=missing-leading-slash
    intended=deny effective=allow
    Adapter 'grpc-go-pre-1.79.3' routes 'admin.v1.AdminService/DeleteUser' to protected method /admin.v1.AdminService/DeleteUser but authorization evaluated 'admin.v1.AdminService/DeleteUser', so the deny rule did not match.
  [CRITICAL] GAC001 Authorization bypass through method-path canonicalization
    method=/admin.v1.AdminService/RotateKey adapter=grpc-go-pre-1.79.3
    witness='admin.v1.AdminService/RotateKey' transform=missing-leading-slash
    intended=deny effective=allow
    Adapter 'grpc-go-pre-1.79.3' routes 'admin.v1.AdminService/RotateKey' to protected method /admin.v1.AdminService/RotateKey but authorization evaluated 'admin.v1.AdminService/RotateKey', so the deny rule did not match.
  [LOW] GAC004 Non-canonical method path accepted without a decision change
    method=/health.v1.Health/Check adapter=grpc-go-pre-1.79.3
    witness='health.v1.Health/Check' transform=missing-leading-slash
    intended=allow effective=allow
    Adapter 'grpc-go-pre-1.79.3' accepts non-canonical witness 'health.v1.Health/Check' for /health.v1.Health/Check without changing the authorization decision.
Reported by Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-grpcauth
```

Exit code: `1` (critical findings above `--fail-on critical`).

### Clean baseline

```bash
uv run baysoz-grpcauth scan \
  --policy examples/safe-policy.yaml \
  --registry examples/methods.txt \
  --profile grpc-go-strict \
  --format text
```

```text
baysoz-grpcauth 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
policy=safe-default-deny source=examples/safe-policy.yaml
registry=examples/methods.txt methods=3
profiles=grpc-go-strict
reference=deny-overrides
summary: critical=0 high=0 medium=0 low=0 note=0
No conformance findings.
Reported by Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-grpcauth
```

Exit code: `0`.

## Policy format

```yaml
version: 1
name: edge-authorization
default: deny
precedence: deny-overrides
rules:
  - id: allow-health
    effect: allow
    methods:
      - exact:/health.v1.Health/Check
  - id: deny-admin
    effect: deny
    methods:
      - prefix:/admin.v1.AdminService/
      - glob:/internal.*/Delete*
```

Matchers are intentionally not regular expressions:

| Matcher | Semantics |
| --- | --- |
| `exact:` | byte equality |
| `prefix:` | startswith |
| `suffix:` | endswith |
| `glob:` | `*` and `?` via a bounded O(n*m) dynamic program |

Precedence: `deny-overrides`, `allow-overrides`, or `first-match`. Reference
semantics are always deny-dominant.

Unknown keys, duplicate rule IDs, empty rules, and regex-like matcher kinds are
rejected with exit code `2`.

## Built-in adapter profiles

| Profile | Routing | Authz exposure |
| --- | --- | --- |
| `grpc-go-strict` | strict canonical only | canonical |
| `grpc-go-pre-1.79.3` | tolerates missing leading slash | raw |
| `edge-normalizing-raw-authz` | normalizes broad corpus | raw |
| `lenient-proxy-canonical-authz` | normalizes broad corpus | canonical |
| `casefold-proxy-raw-authz` | case-insensitive registry lookup | raw |
| `backslash-proxy-raw-authz` | backslash as separator | raw |

Custom profiles use the same fields as YAML. Run `baysoz-grpcauth profiles` to
list them and `baysoz-grpcauth rules` to list the finding catalog.

## Finding classes

| ID | Severity | Finding |
| --- | --- | --- |
| GAC001 | critical | Protected method reached; deny missed because authz saw another string |
| GAC002 | critical | Configured precedence lets allow override an explicit deny |
| GAC003 | high | Non-canonical path routes to a different registered method |
| GAC004 | low | Non-canonical spelling accepted with no decision change |
| GAC005 | medium | Canonical-allowed method becomes an effective deny |
| GAC006 | low | Deny rule matches no registered method or witness |

## CI integration

```bash
uv run baysoz-grpcauth scan \
  --policy policy.yaml \
  --registry methods.txt \
  --format sarif \
  --output baysoz-grpcauth.sarif \
  --fail-on high
```

Upload `baysoz-grpcauth.sarif` to GitHub code scanning, or consume the stable
JSON with any policy engine. The SARIF contains rule metadata, security
severity, witnesses, intended/effective decisions, and source locations.

## Architecture

```text
policy.yaml ─────┐
methods.txt ─────┼──> strict loaders ──> differential analyzer ──> text | JSON | SARIF
profiles.yaml ───┘                                │
                                                  └──> exit code (0/1/2)
```

The analyzer keeps **routing** and **authorization exposure** as separate
outcomes. That separation is what exposes real bypasses: an adapter can route
correctly while handing authz a different string. The canonical parser is the
single source of truth; every adapter must produce a canonical method or reject
the request.

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quality gates

```bash
uv venv --python 3.13
uv pip install -e .
uv pip install pytest
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

The suite covers canonical parsing, adversarial variants, every matcher,
precedence models, all six built-in profiles, CVE-2026-33186 reproduction,
routing collisions, overblocking, dead deny rules, determinism, JSON/SARIF
validity, CLI version/help attribution, error paths, and output files.

## Security posture

- Offline: no sockets, no subprocesses, no remote fetch.
- `yaml.safe_load` only; closed schema with unknown-key rejection.
- No `eval`, `exec`, `pickle`, or plugin loading.
- No arbitrary regex; ReDoS-resistant glob matcher.
- Resource caps on rules, matchers, methods, profiles, and patterns.
- Deterministic output with no timestamps, secrets, or environment leakage.

Report vulnerabilities to **baysozlabs@proton.me**. See [`SECURITY.md`](SECURITY.md).

## Documentation

- [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) — live ecosystem signals,
  CVE evidence, gap analysis, personas, risks.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — data flow, canonical grammar,
  adapter model, policy semantics, determinism, threat model.
- [`PLAN.md`](PLAN.md) — delivery phases and post-release roadmap.
- [`SECURITY.md`](SECURITY.md) — disclosure policy and security model.
- [`CHANGELOG.md`](CHANGELOG.md) — release notes.

## License

MIT © 2026 **Baysöz Labs** <baysozlabs@proton.me>. See [`LICENSE`](LICENSE).

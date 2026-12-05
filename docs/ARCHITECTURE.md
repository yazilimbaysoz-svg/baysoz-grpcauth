# Architecture

**Baysöz Labs** · [baysozlabs@proton.me](mailto:baysozlabs@proton.me)

## System context

`baysoz-grpcauth` is an offline differential analyzer. It consumes three
declarative inputs and produces one deterministic report:

```text
policy.yaml ─────┐
registry.txt ────┼──> loader/validator ──> analyzer ──> text | JSON | SARIF
profiles.yaml ───┘                              │
                                                └──> exit code
```

No network calls. No gRPC server. No local LLM. No container. No database.

## Data flow

1. `config.load_policy` validates the policy against a closed schema.
2. `config.load_registry` parses canonical gRPC method paths.
3. `config.load_profiles` validates optional adapter profiles.
4. `adapters.BUILTIN_PROFILES` supplies the default profile matrix.
5. `canon.variants` generates the adversarial spelling corpus per method.
6. `adapters.AdapterProfile.route` models routing and the value exposed to
   authorization as two separate outcomes.
7. `models.Policy.evaluate` applies configured precedence.
8. `models.Policy.reference_decision` applies deny-dominant security intent.
9. `engine.analyze` compares reference, configured, and effective decisions and
   emits findings with witnesses.
10. `render` serializes text, stable JSON, or SARIF 2.1.0.
11. `render.exit_code` maps severity to a CI exit code.

## Canonical method identity

The gRPC wire contract defines `:path` as:

```text
/<service>/<method>
```

- `service` is a dot-separated protobuf package and type name.
- `method` is a protobuf identifier.
- Both are case-sensitive.
- There is exactly one separator between service and method.
- Query strings, fragments, percent escapes, backslashes, control characters,
  duplicate slashes, dot segments, and trailing slashes are not canonical.

`canon.parse_canonical` is the single source of truth. Every adapter must either
produce a canonical path or reject the request.

## Adapter model

An adapter profile has two independent behaviors:

1. **Routing normalization**: which raw spellings are accepted, and which
   canonical method they route to.
2. **Authorization exposure**: whether authorization sees `raw`, `normalized`,
   or `canonical`.

This separation is the core insight. Dangerous adapters often normalize routing
correctly while passing the raw string to authz. Safe adapters either reject
non-canonical input or expose the canonical value.

Built-in profiles:

| Profile | Routing | Authz exposure |
| --- | --- | --- |
| `grpc-go-strict` | strict canonical only | canonical |
| `grpc-go-pre-1.79.3` | tolerates missing leading slash | raw |
| `edge-normalizing-raw-authz` | normalizes broad corpus | raw |
| `lenient-proxy-canonical-authz` | normalizes broad corpus | canonical |
| `casefold-proxy-raw-authz` | case-insensitive registry lookup | raw |
| `backslash-proxy-raw-authz` | treats backslash as separator | raw |

Custom profiles are validated YAML. Boolean flags are explicit; no implicit
normalization is performed.

## Policy semantics

Rules contain one or more matchers. Matcher kinds:

- `exact:` byte equality.
- `prefix:` startswith.
- `suffix:` endswith.
- `glob:` `*` and `?`, implemented by an iterative O(n*m) dynamic program.

Arbitrary regular expressions are not supported. This removes catastrophic
backtracking from the threat model. A rule with multiple matchers matches if any
matcher matches.

Precedence models:

- `deny-overrides`: any matching deny wins; otherwise any matching allow; else
  default.
- `allow-overrides`: any matching allow wins; otherwise any matching deny; else
  default.
- `first-match`: first matching rule in document order wins; else default.

Reference semantics are always deny-dominant. A policy is judged against the
question: "would an explicit deny for the canonical path win?" This is the
security intent, independent of accidental precedence configuration.

## Finding classes

| ID | Slug | Severity | Meaning |
| --- | --- | --- | --- |
| GAC001 | canonicalization-bypass | critical | Protected method reached, deny missed because authz saw another string |
| GAC002 | precedence-bypass | critical | Configured precedence lets allow override an explicit deny |
| GAC003 | routing-collision | high | Non-canonical path routes to a different method |
| GAC004 | noncanonical-acceptance | low | Non-canonical spelling accepted with no decision change |
| GAC005 | overblock | medium | Canonical-allowed method becomes an effective deny |
| GAC006 | dead-deny-rule | low | Deny rule matches no registered method or witness |

Each finding carries: method, adapter, witness, transformation, intended
decision, effective decision, source location, and a human-readable message.

## Determinism

- Findings are deduplicated by rule, method, adapter, witness, transformation,
  intended, and effective decision.
- Findings are sorted by severity rank, rule ID, method, adapter, witness, and
  transformation.
- JSON keys are sorted; no timestamps or random values are emitted.
- SARIF rule order is fixed by the catalog, and `ruleIndex` is stable.
- The adversarial corpus is a fixed tuple per method.

The same inputs produce byte-identical reports on every run.

## Security properties

- Offline: no sockets, no subprocesses, no remote fetch.
- Safe YAML: `yaml.safe_load` only; unknown keys are rejected.
- No `eval`, `exec`, `pickle`, or dynamic imports from input.
- No arbitrary regex; bounded glob matching only.
- Resource caps: 512 rules, 256 matchers per rule, 5,000 methods, 64 profiles,
  1,024-character patterns.
- All operator errors are typed and surfaced with exit code 2; findings use exit
  code 1 above threshold; clean scans use exit code 0.

## Package layout

```text
src/baysoz_grpcauth/
  __init__.py      version and attribution
  __main__.py      python -m entry point
  cli.py           argparse surface and profile resolution
  config.py        strict YAML and registry loaders
  canon.py         canonical parser, variants, normalization helpers
  adapters.py      routing/exposure profiles
  models.py        immutable domain model and policy evaluation
  matching.py      ReDoS-resistant glob matcher
  engine.py        differential analyzer
  rules.py         rule catalog and severity policy
  render.py        text, JSON, SARIF, exit code
  errors.py        typed failures
```

## Extensibility

- Add a custom adapter profile in YAML without changing code.
- Add a new normalization primitive in `canon.py` and cover it with tests.
- Add a finding class in `rules.py` and emit it from `engine.py`.
- The SARIF catalog is generated from the rule catalog, so new rules
  automatically appear in CI reports.

Maintained by Baysöz Labs <baysozlabs@proton.me>.

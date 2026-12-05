# Delivery Plan

**Baysöz Labs** · [baysozlabs@proton.me](mailto:baysozlabs@proton.me)

## Mission

Ship a production-grade offline oracle that detects gRPC authorization bypasses
caused by method-path canonicalization disagreement and policy-precedence bugs.

## Phase 0 — Market and threat research (complete)

- Mine live GitHub issues and repositories for gRPC authorization failures.
- Confirm CVE-2026-33186 / GHSA-p77j-4mvh-x3m3 as the anchor signal.
- Audit the Baysöz Labs repository portfolio for overlap.
- Lock the scope to offline method-identity and policy-precedence analysis.

Exit criteria: documented in `docs/MARKET_RESEARCH.md`.

## Phase 1 — Domain model (complete)

- Canonical `:path` grammar and parser.
- Adversarial spelling corpus.
- Immutable policy, rule, matcher, route, finding, and result models.
- Deny-dominant reference semantics.

Exit criteria: unit tests cover valid and invalid canonical inputs.

## Phase 2 — Adapter and policy engine (complete)

- Routing/exposure separation.
- Built-in adapter profiles including a CVE-2026-33186 reproduction.
- Exact, prefix, suffix, and bounded glob matchers.
- Deny-overrides, allow-overrides, and first-match precedence.
- Differential finding engine with deduplication and stable sorting.

Exit criteria: vulnerable fixture produces a critical finding; strict fixture is
clean.

## Phase 3 — Enterprise surfaces (complete)

- CLI: `scan`, `rules`, `profiles`, `--version`, `--help`.
- Text, stable JSON, and SARIF 2.1.0 reports.
- `--fail-on` severity gate and `--output` file support.
- Strict YAML loaders with unknown-key rejection and resource caps.
- Attribution in every public surface.

Exit criteria: CLI tests pass; SARIF validates as JSON and includes rule
metadata.

## Phase 4 — Quality gates (complete)

- `uv venv && uv pip install -e . && uv pip install pytest`.
- `uv run pytest -q`.
- `ruff check --select E,F,W,S,B .`.
- `semgrep --config p/default --error .`.
- Iterate to zero findings.

Exit criteria: all gates green.

## Phase 5 — Supreme Grand Jury Tribunal (complete)

- Run the built CLI against real adversarial fixtures.
- Verify the CVE-2026-33186 reproduction produces a critical witness.
- Verify a strict, default-deny configuration produces zero findings.
- Verify JSON and SARIF parse and contain attribution.
- Require unanimous pass before release.

Exit criteria: unanimous pass recorded in the release notes.

## Phase 6 — Publication (complete)

- Create the public GitHub repository.
- Push `main` with the release commit.
- Add topics for discovery.
- Write `.factory-result.json` in the showcase workspace.

Exit criteria: repository reachable, CI workflow present, result JSON valid.

## Post-release roadmap

- v1.1: descriptor-set ingestion to auto-discover registered methods.
- v1.2: Envoy `ext_authz` and Istio `AuthorizationPolicy` exporters.
- v1.3: gRPC-Web and Connect protocol path profiles.
- v1.4: signed policy bundles and policy diffing across releases.
- v1.5: SARIF fingerprint stability across line moves.

## Non-goals

- Live traffic generation.
- Exploit weaponization beyond path spelling.
- Hosted dashboards or SaaS dependencies.
- LLM-based policy interpretation.

Maintained by Baysöz Labs <baysozlabs@proton.me>.

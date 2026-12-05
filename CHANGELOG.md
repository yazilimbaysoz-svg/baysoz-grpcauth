# Changelog

All notable changes to this project are documented here.

**Baysöz Labs** · [baysozlabs@proton.me](mailto:baysozlabs@proton.me)

The format follows Keep a Changelog, and the project adheres to Semantic
Versioning.

## [1.0.0] - 2026-12-05

### Added

- Offline gRPC method-path canonicalization oracle.
- Canonical `:path` parser with strict protobuf identifier validation.
- Adversarial spelling corpus: missing and double leading slash, duplicate and
  dot segments, single and double percent encoding, case variants, backslashes,
  query and fragment suffixes, control characters, absolute-form targets, and
  semicolon suffixes.
- Six built-in adapter profiles, including a faithful CVE-2026-33186
  reproduction (`grpc-go-pre-1.79.3`) and a safe strict profile.
- Routing vs. authorization-exposure separation.
- Exact, prefix, suffix, and ReDoS-resistant glob matchers.
- Deny-overrides, allow-overrides, and first-match precedence.
- Deny-dominant reference evaluation.
- Findings GAC001 through GAC006 with witnesses, intended/effective decisions,
  and source locations.
- Text, stable JSON, and SARIF 2.1.0 reports.
- `scan`, `rules`, and `profiles` CLI commands with `--version` and `--help`.
- `--fail-on` severity threshold and `--output` file support.
- Strict YAML schema validation with unknown-key rejection and resource caps.
- Comprehensive pytest suite, Ruff quality gate, and Semgrep security gate.
- MIT license, CI workflow, and enterprise documentation set.

### Security

- No network access, no subprocesses, no arbitrary regex, and no dynamic code
  execution.
- Offline CVE-2026-33186 reproduction validated by the Supreme Grand Jury
  Tribunal.

### Attribution

Baysöz Labs <baysozlabs@proton.me>.

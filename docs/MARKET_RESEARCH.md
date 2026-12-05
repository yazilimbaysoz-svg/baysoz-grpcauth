# Market Research: gRPC Method-Identity Authorization Gates

**Baysöz Labs** · [baysozlabs@proton.me](mailto:baysozlabs@proton.me)

Research date: 2026-12-05. All repository and issue signals below were collected
live with `gh search repos`, `gh search issues`, and `gh repo view`. Star counts
are point-in-time observations, not marketing claims.

## Executive decision

Build `baysoz-grpcauth`: a deterministic, offline conformance oracle that
generates adversarial spellings of gRPC method paths, routes them through
real-world adapter profiles, and compares the routed method with the exact value
exposed to the authorization layer. The release gate emits text, stable JSON,
and SARIF 2.1.0.

The product exists because gRPC authorization failures are **parser-differential
failures**, not policy-language failures. A policy can be syntactically perfect
and still be bypassed when the router and the authorization interceptor disagree
about the canonical identity of the request.

## Live signal 1: a critical 2026 canonicalization CVE

`CVE-2026-33186` / `GHSA-p77j-4mvh-x3m3` is a CVSS 9.1 authorization bypass in
`google.golang.org/grpc < v1.79.3`, published 2026-03-17.

The root cause is exactly the class this project generalizes:

- gRPC-Go routing accepted a request whose HTTP/2 `:path` omitted the mandatory
  leading slash, for example `Service/Method` instead of `/Service/Method`.
- The request still routed to the intended service method.
- Path-based authorization interceptors evaluated the raw, non-canonical path.
- A deny rule written for `/Service/Method` did not match `Service/Method`.
- A fallback allow rule then authorized the request.

This is CWE-285 (Improper Authorization) plus CWE-20 (Improper Input
Validation). It is a canonicalization bug that survives every unit test that
only exercises canonical method names.

Evidence observed on 2026-12-05:

- `DataDog/datadog-agent#48151` (opened 2026-03-21) documents the CVE, affected
  modules, and the upgrade to v1.79.3.
- `casdoor/casdoor#5310` (opened 2026-03-23) reports the same bypass in a shipped
  container image.
- Additional repository issues observed in the same search window include
  `devnullvoid/pvetui#103`, `tacplus-dev/letsencrypt#7`,
  `r4sd/terraform-provider-hyperv#31`, and a false-positive triage discussion in
  `ipfs/kubo#11283`.

The CVE is a single implementation and a single spelling. The underlying
failure mode is broader: every gRPC server, gateway, proxy, and sidecar can have
its own normalization rules.

## Live signal 2: ecosystem blast radius

Point-in-time repository observations:

| Repository | Stars | Relevance |
| --- | ---: | --- |
| `grpc/grpc-go` | 23,135 | Go gRPC implementation, directly affected by CVE-2026-33186 |
| `grpc/grpc-java` | 12,081 | Java server and interceptor ecosystem |
| `grpc/grpc-node` | 4,843 | Node.js gRPC and gRPC-Web deployments |
| `envoyproxy/envoy` | 29,345 | Edge and service-mesh routing layer that can normalize paths |

These are not toy dependencies. A single canonicalization disagreement between
an edge proxy and an application interceptor can cross an authorization boundary
for every service behind that edge.

## Live signal 3: the tooling gap is real

A live search for `grpc authorization` sorted by stars returned mostly
single-digit projects. The most relevant result was `o3co/grpc.authz` with 2
stars, which declares policy in proto options and enforces it with interceptors.
That is a runtime library, not an offline CI oracle.

Searches for `cross-site websocket hijacking`, `HTTP/2 request smuggling`, and
`DNSSEC validation` show adjacent demand, but they do not address method
identity. Existing Baysöz Labs repositories already cover RBAC, NetworkPolicy,
Gateway API routes, CEL admission, OIDC, OAuth authorization codes, JOSE/JWT,
and SSRF canonicalization. None covers gRPC `:path` identity.

What is missing:

1. A corpus of adversarial method spellings that is independent of any one
   framework.
2. A model of **routing** and **authorization exposure** as separate decisions.
3. A deny-dominant reference semantics that catches precedence bugs.
4. Deterministic witnesses suitable for pull-request review.
5. A SARIF output that fails CI at a configurable severity threshold.

## Personas and jobs to be done

### Application security and red teams

- Reproduce a CVE-class parser differential against a candidate policy before a
  deployment.
- Produce evidence for a fix review without running a live cluster.
- Attach a SARIF artifact to a security ticket.

### Platform and API gateway teams

- Compare the path normalization of an edge proxy with the method string seen by
  the authorization interceptor.
- Prove that `grpc-go`, Envoy, gRPC-Web, and a custom gateway agree on method
  identity.
- Block a release when a deny rule is shadowed by precedence.

### Framework and library maintainers

- Turn an advisory regression test into a repeatable corpus.
- Keep a canonicalization matrix in CI across releases.
- Demonstrate that a lenient parser is not automatically an authorization bug
  when the canonical value is exposed to authz.

## Why 2026-2027

- gRPC remains the default internal RPC transport for service meshes, and HTTP/2
  edge proxies are now normal in front of gRPC services.
- Tool-calling and agent runtimes increasingly expose gRPC and gRPC-Web
  endpoints. Method identity is becoming an authorization boundary for
  machine-to-machine actions, not only human APIs.
- Supply-chain security gates already consume SARIF. A canonicalization oracle
  can plug into the same CI surface as SAST and container scanning.
- The 2026 gRPC-Go advisory proved that a one-character routing leniency can be
  a critical authorization bypass. The market needs a general oracle, not a
  one-off patch note.

## Competitive landscape

| Approach | What it covers | What it misses |
| --- | --- | --- |
| Framework unit tests | One implementation, canonical paths | Cross-parser disagreement, proxies, precedence |
| Live integration tests | Real deployment behavior | Slow, environment-heavy, hard to gate on every PR |
| Protocol fuzzers | Parser crashes | Authorization decisions and policy reachability |
| Policy engines (OPA, Cedar, `grpc/authz`) | Decision language | Whether the input identity is canonical |
| `buf` breaking-change detection | IDL compatibility | Runtime `:path` spellings and authz exposure |
| This oracle | Canonicalization differential + policy precedence + SARIF | Live exploit execution (by design, offline) |

## Product scope

In scope:

- Canonical gRPC `:path` parsing.
- Adversarial spelling generation: missing/double leading slash, duplicate and
  dot segments, percent encoding, double encoding, case folding, backslashes,
  query and fragment suffixes, control characters, absolute-form targets.
- Adapter profiles that separate routing from authorization exposure.
- Policies with exact, prefix, suffix, and ReDoS-resistant glob matchers.
- Deny-overrides, allow-overrides, and first-match precedence.
- Deny-dominant reference evaluation.
- Text, stable JSON, and SARIF 2.1.0 reports.
- Exit-code gates.

Out of scope for v1.0.0:

- Sending network traffic.
- Running a gRPC server or proxy.
- Parsing protobuf descriptors.
- Local LLMs or hosted services.
- Exploit payload generation beyond method-path spellings.

## Success metrics

- Zero findings on a strict, default-deny, canonical-exposure configuration.
- A critical finding on a faithful CVE-2026-33186 reproduction in under one
  second.
- Deterministic output across repeated runs and machines.
- CI adoption measured by SARIF ingestion and release-gate failures that are
  fixed rather than suppressed.
- A reviewable witness for every finding.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Model drift from real implementations | Adapter profiles are explicit, small, and reviewable; custom profiles are YAML |
| False positives from intentional leniency | Non-canonical acceptance is low severity; the default fail threshold is high |
| ReDoS in user patterns | No arbitrary regex; bounded glob matcher only |
| Config typos weakening the gate | Strict schema with unknown-key rejection |
| Nondeterministic CI output | Sorted findings, no timestamps, stable JSON keys |
| Scope creep into live exploitation | Offline-only architecture and documented out-of-scope list |

## References

- CVE-2026-33186 / GHSA-p77j-4mvh-x3m3, gRPC-Go authorization bypass.
- `DataDog/datadog-agent#48151`, CVE-2026-33186 upgrade evidence.
- `casdoor/casdoor#5310`, shipped-image exposure.
- `grpc/grpc-go`, canonical gRPC implementation and advisory history.
- `envoyproxy/envoy`, edge normalization and routing behavior.
- `C2SP/x509-limbo`, prior art for conformance corpora as a product surface.
- Baysöz Labs existing conformance-oracle portfolio in `existing-repos.json`.

Maintained by Baysöz Labs <baysozlabs@proton.me>.

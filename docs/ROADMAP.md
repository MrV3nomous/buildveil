# Engineering roadmap

Buildveil is being developed in three deliberate stages. A feature is considered complete only after its behavior is specified, tested against a relevant reference implementation or conformance corpus, and documented with its limitations.

## Stage 1: competitive parity and correctness

| Capability | Current status | Completion requirement |
|---|---|---|
| Build-context file selection | Partial | Match Docker's effective context contents, including edge cases |
| `.dockerignore` semantics | Partial | Pass Moby patternmatcher conformance tests |
| Dockerfile-specific ignore files | Basic precedence | Validate precedence and path semantics against Docker |
| Included and excluded file inventory | Partial | Explain each decision and expose stable machine-readable output |
| File and directory size accounting | Not implemented | Correct accounting for nested, ignored and sparse files |
| Sensitive filename detection | Basic | Expand coverage, test false positives and configurable policy |
| Secret content detection | Basic | Broader tested patterns, entropy support and redaction guarantees |
| Dockerfile `COPY` and `ADD` analysis | Not implemented | Resolve source paths, globs, stages and context boundaries correctly |
| Compose contexts | Not implemented | Resolve Compose files, interpolation and multiple build contexts |
| Multiple contexts | Not implemented | Model named contexts and additional build inputs |
| JSON output | Implemented | Version and document the schema |
| SARIF output | Basic | Validate against the SARIF schema and GitHub code scanning |
| GitHub annotations | Not implemented | Correct workflow-command escaping and annotation limits |
| CI failure policies | Basic strict mode | Configurable severity thresholds and policy evaluation |
| Baselines and suppressions | Not implemented | Stable fingerprints, expiry and auditable suppression behavior |
| Safe automatic fixes | Not implemented | Dry-run first, semantic validation and explicit user approval |
| Cross-platform behavior | CI configured | Run full behavior tests on all supported operating systems |

## Stage 2: measured performance

The target is at least 4x improvement on selected, published benchmark workloads after Stage 1 correctness is established. It is not a claim about every workload or detection accuracy.

Benchmarks will record cold and warm runtime, files per second, bytes per second, peak resident memory, CPU time and startup overhead. Workloads will include small services, large monorepos, deeply nested trees, ignored dependency directories, large files and high file counts. Every optimization must preserve the conformance and security test suite.

Likely optimization areas include bounded parallel scanning, compiled and reused detection patterns, allocation reduction, directory traversal, streaming and incremental cache design. No optimization is accepted solely because it improves a synthetic microbenchmark.

## Stage 3: five differentiators

These are product hypotheses, not claims of uniqueness. Each will be checked against the market before implementation and described as differentiated only when evidence supports it.

1. **Build Context Security Simulation** — a precise, explainable view of files and metadata presented to the builder, including risk and provenance.
2. **Ignore Rule Impact Simulator** — preview proposed ignore changes and prove which required build inputs would be excluded before applying a fix.
3. **Build Context Regression Protection** — compare trusted baselines and flag newly introduced credentials, unexpected files and context growth.
4. **Secret Exposure Remediation Engine** — recommend context ignores, BuildKit secret mounts or runtime secret injection based on where a value is used; never rewrite files without approval.
5. **Build Context Policy Engine** — reusable local and organization policy for forbidden files, secret classes, context budgets and approved build inputs.

## Engineering gates

- No raw secret values in output, logs, diagnostics or telemetry.
- No silent success after an incomplete filesystem walk.
- Deterministic machine-readable output where ordering is meaningful.
- Regression tests for every fixed defect.
- Docker behavior checked against upstream reference behavior.
- Reproducible benchmarks before performance claims.
- Explicit limitations and threat model in user-facing documentation.
- Small dependency footprint and cross-platform release artifacts.

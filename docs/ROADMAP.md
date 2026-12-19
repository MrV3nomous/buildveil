# Engineering roadmap

Feature parity is a release gate, not a marketing claim. Each row below is complete only when its implementation, reference tests, integration tests, documentation and supported-platform behavior have been verified.

## Stage 1: competitive parity and correctness

| Capability | 0.2.0 status | Remaining completion gate |
|---|---|---|
| Context inventory and logical byte accounting | Implemented | Validate edge cases against actual Docker/BuildKit context packaging, including sparse files, metadata and symlinks |
| `.dockerignore` matching | Partial | Pass upstream Moby `patternmatcher` conformance/differential suite on Linux, macOS and Windows |
| Dockerfile-specific ignore selection | Implemented precedence | Verify nested Dockerfile/context combinations against Docker |
| Rule explanations | Implemented | Differential tests for all path and ancestor decisions |
| Unused/shadowed ignore diagnostics | Basic | Broaden semantic diagnostics and false-positive tests |
| Context budgets and largest paths | Implemented | Compare logical accounting against Docker reference fixtures |
| Content-based secret scanning | Implemented, finite patterns | Expand rule corpus; differential test with realistic benign/secret fixtures; evaluate Gitleaks/Trivy coverage |
| Incomplete-scan reporting | Implemented for known skipped entries | Add race/change detection and broader filesystem error tests |
| Dockerfile `COPY`/`ADD` checks | Common forms | Parse full Dockerfile/BuildKit grammar and validate stage, glob, flag, heredoc and context-boundary cases |
| Compose contexts and overlays | Local contexts and inline Dockerfiles | Test the full Compose specification, interpolation, Bake integration and every additional-context form |
| Git/Docker/npm drift | Basic local integration | Complete Git ignore-rule diagnostics and test npm workspace/package edge cases |
| Policy, suppression and baselines | Implemented basic JSON policy and fingerprints | Add expiry, ownership, auditability, policy versioning and schema validation |
| Safe remediation | Preview and apply suggested ignore entries | Prove impact against Docker; stronger rollback, conflict and approval handling |
| SARIF and GitHub annotations | Implemented basic formats | Validate with official SARIF schema and GitHub code-scanning ingestion; escape/truncation conformance tests |
| Hadolint and Buildx | Optional external adapters | E2E runs against pinned tool versions on all supported OSs |
| Trivy, Dockle, Scout, dive, DockSec, DockerDNA and Docker Doctor | Optional external adapters or CLI pass-through | E2E runs against pinned versions, real image fixtures and output-version compatibility matrix; CLI pass-through is not a native implementation |
| SBOM generation | Syft/Trivy/Scout adapters | Validate CycloneDX/SPDX schemas and semantic package completeness |
| HTML report | Self-contained report | Accessibility, large-inventory performance and richer interactive editing/preview |
| IDE interface | Three-command VS Code extension implemented; installed-VSIX smoke tests pass locally on Windows with VS Code 1.85.0 and 1.151.1; renderer unit tests cover core display and filtering | Run the Ubuntu version matrix; assert rendered data against real scans inside the installed Extension Host; cover missing-executable and scanner-error paths; validate remote workspaces; decide on Marketplace publication |
| AI explanations/remediation | Opt-in Ollama, OpenAI, Anthropic and Google Gemini advisory generation | Add provider-version compatibility tests, offline guidance fixtures and user-configurable prompt templates; retain human approval |
| Public API | Go API and JavaScript/TypeScript SDK | Stable documented API and semver compatibility tests |
| Cross-platform runtime | CI configured; Linux runtime tested here | Execute integration suite on Windows and macOS, not only cross-build |

## Stage 2: measured performance

The target is at least 4x improvement on selected, published workloads after Stage 1 correctness is established. It is not a claim about every workload or detection accuracy.

Benchmarks will record cold and warm runtime, files per second, bytes per second, peak resident memory, CPU time and startup overhead. Workloads will include small services, large monorepos, deeply nested trees, ignored dependency directories, large files, Compose projects and high file counts. Every optimization must preserve the conformance and security suite.

## Stage 3: five differentiators

These remain product hypotheses until the market is audited again and evidence supports differentiation.

1. Build-context security simulation with file provenance and build-stage reachability.
2. Secret-to-build-stage tracing and exposure-path analysis.
3. Ignore impact simulation that checks inclusion, secret exposure and Dockerfile build breakage before editing.
4. Context regression protection across commits, branches and trusted release baselines.
5. Evidence-backed remediation recommendations for ignore rules, BuildKit secret mounts and runtime secret injection.

## Engineering gates

- No raw secret values in output, logs, diagnostics or telemetry.
- No clean status after an incomplete scan without a visible incomplete marker and non-zero policy option.
- Deterministic machine-readable output where ordering is meaningful.
- Regression tests for every fixed defect.
- Docker behavior checked against upstream reference behavior.
- External tools pinned and exercised in CI integration jobs.
- Reproducible benchmarks before performance claims.
- Explicit limitations and threat model in user-facing documentation.
- Dependency and licence review for every dependency or vendored implementation.

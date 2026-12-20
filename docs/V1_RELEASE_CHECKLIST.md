# Buildveil v1.0 Completion Checklist

This document defines the engineering and product-readiness gates for Buildveil 1.0.

The objective is not feature parity with every Docker security product. The objective is to make Buildveil's declared capabilities dependable, secure, testable, documented and usable by independent developers.

A capability is not complete merely because its command exists or its unit tests pass. Completion requires evidence appropriate to the capability.

## Status rules

- [ ] Not completed.
- [x] Completed with recorded evidence.
- PARTIAL: implementation exists, but one or more important validation gates remain.
- BLOCKED: cannot be completed until a dependency or design decision is resolved.
- OUT OF SCOPE: deliberately not part of Buildveil 1.0.

Do not mark a gate complete based on an assumption. Record the test, environment and result in the relevant section or linked issue.

---

## 0. Existing v0.2.5 release baseline

The following evidence was recorded for the v0.2.5 release on 2026-12-20. Passing CI, published assets and independent post-download verification are tracked separately.

- [x] v0.2.5 published as a GitHub Release.
- [x] Six release archives and `checksums.txt` attached to the release.
- [x] Release workflow completed successfully after the Go and product-integration workflows.
- [x] Go tests, vet and cross-platform builds passed in CI on Linux, macOS and Windows with Go 1.26.x and 1.27.x.
- [x] Go race-detector workflows passed with Go 1.26.x and 1.27.x.
- [x] JavaScript SDK checks and tests passed in CI.
- [x] VS Code static checks, renderer tests and installed-VSIX integration matrix passed.
- [x] Installed-VSIX matrix passed on Ubuntu for VS Code 1.85.0 and 1.151.1; the same versions also passed locally on Windows.
- [x] Real Docker Buildx checks, BuildKit context parity, COPY/ADD validation and Docker Compose build passed in integration CI.
- [x] Repository-local composite GitHub Action consumer smoke test passed.
- [x] GoReleaser snapshot validation passed.
- [ ] Downloaded release archives and all six SHA-256 checksums have not yet been independently verified on each target platform.
- [ ] Runtime validation of all six released platform/architecture combinations remains open.

These checks establish the v0.2.5 release baseline. They do not close the independent-consumer, full compatibility or all-platform runtime gates below.
## M1 - Go toolchain compatibility evidence

Windows AMD64 validation completed on the hardening branch:

- Go 1.26.12: `go test -count=1 ./...`, `go vet ./...`, `go build -trimpath -o <binary> ./cmd/buildveil`, and `go mod verify` passed.
- Go 1.27.5: the same test, vet, build and module-verification commands passed.
- The working tree remained clean after both toolchain runs.

This establishes toolchain compatibility on Windows AMD64 only. Linux and macOS coverage remains the responsibility of the cross-platform CI matrix; it does not establish runtime validation of all six release archives.

---

## 1. P0 — Core scanner correctness and security

These are release-blocking. Buildveil must not misrepresent what enters a Docker build.

### 1.1 Docker ignore compatibility

- [x] Build a differential test suite against Moby's Docker ignore pattern matcher.
- [x] Cover ordered rules, negation, directory matching, root-relative paths, leading/trailing slashes, wildcards, double-star patterns, character classes, comments and whitespace.
- [x] Cover BOM, LF, CRLF and other supported newline cases.
- [x] Cover Dockerfile-specific ignore-file precedence.
- [x] Cover nested contexts and multiple Dockerfiles.
- [x] Compare the effective included/excluded path set, not just individual pattern results.
- [x] Run the differential suite on Linux, macOS and Windows.
- [x] Document any deliberate compatibility differences.

**Exit criterion:** every supported behaviour in the declared compatibility scope agrees with the reference implementation. Unsupported cases must be explicit; they must not silently produce a confident but incorrect inventory.

**Recorded evidence — Buildveil commit 83838fd; CI and Product integration both passed on this commit:**

- Reference version: github.com/moby/patternmatcher v0.6.1, pinned in go.mod. The production matcher is implemented in internal/ignore/ignore.go; Moby is used as a test reference.
- Parser and matcher differential corpus: internal/ignore/differential_test.go covers ordered rules, negation, parent-directory matching, root-relative paths, slash normalization, wildcards, **, character classes, escaped metacharacters, comments, whitespace, invalid patterns, UTF-8 BOM, LF, CRLF, mixed LF/CRLF and oversized pattern lines.
- The same file includes a selected upstream pattern corpus and Windows-specific separator cases.
- Effective included-path-set comparison: internal/scan/ignore_effective_set_test.go compares Buildveil's inventory with Moby's matcher.
- Directory pruning and re-inclusion: internal/scan/ignore_pruning_test.go compares inventory decisions with Moby and verifies ignored descendants are pruned only when no applicable re-inclusion requires traversal.
- Dockerfile-specific precedence, separate rules for multiple Dockerfiles, nested build contexts and root .dockerignore fallback: internal/scan/ignore_precedence_test.go.
- Cross-platform execution: .github/workflows/ci.yml runs go test ./... on Ubuntu, macOS and Windows. CI run [50269744574](https://github.com/MrV3nomous/buildveil/actions/runs/50269744574) passed all five jobs on commit 83838fd; Product integration run [50269744579](https://github.com/MrV3nomous/buildveil/actions/runs/50269744579) passed all three jobs.

**Declared compatibility scope and deliberate differences:**

- The compatibility claim is limited to the pinned Moby v0.6.1 reference and the committed differential and inventory fixtures. This is not the complete Moby upstream conformance suite and is not certification of all Docker or BuildKit behaviour.
- The explicitly tested newline forms are LF, CRLF and mixed LF/CRLF, with UTF-8 BOM handling. Lone-CR line endings are outside the declared scope.
- Buildveil records the Dockerfile and selected ignore file as inventory metadata for audit visibility. Logical inventory entries and byte totals are not a byte-for-byte representation of the context transferred by a builder.
- Ignored directories may be pruned. Descendants that were not visited are not counted as observed excluded entries; DirectoriesPruned reports the pruning. Negation analysis may conservatively traverse additional directories.
- Real BuildKit comparison remains limited to the representative fixture documented under P0.2; no general BuildKit parity claim is made.

### 1.2 Build-context inventory correctness

- [x] Create representative fixtures for ordinary applications, monorepos, nested build contexts and large directory trees.
- [x] Compare Buildveil's inventory and ignore decisions with real Docker/BuildKit behaviour where observable.
- [x] Verify included/excluded file counts and logical byte accounting.
- [x] Verify Dockerfile-specific ignore-file selection.
- [x] Verify unreadable, oversized, symlinked and unsupported entries produce accurate diagnostics.
- [x] Verify incomplete scans cannot be mistaken for complete scans.
- [x] Verify configured file-count, context-size and per-file limits.
- [x] Document the difference between logical inventory size and actual bytes transferred to a builder.

**Exit criterion:** inventories are reproducible against the reference fixtures, and uncertainty or incomplete inspection is clearly reported.

**Recorded evidence — Buildveil commit 2b9cc25:**

- Application, large-tree and monorepo fixtures: internal/scan/inventory_fixtures_test.go and internal/scan/inventory_monorepo_test.go.
- Independent nested-context behaviour, Dockerfile-specific ignore precedence and metadata selection: internal/scan/ignore_precedence_test.go and internal/scan/inventory_pruning_test.go.
- Real BuildKit comparison: .github/workflows/integration.yml exports a representative context using Docker Buildx and compares the resulting paths against both the expected fixture and Buildveil's inventory.
- Filesystem diagnostics: internal/scan/extended_test.go and internal/scan/inventory_diagnostics_unix_test.go cover oversized files, symlinks, unreadable files, unsupported FIFO entries and excluded unsupported entries.
- Resource boundaries: internal/scan/inventory_budget_boundary_test.go, internal/scan/inventory_entry_limit_test.go and internal/scan/inventory_depth_limit_test.go cover exact limits and stopping behaviour.
- Reproducibility: internal/scan/inventory_reproducibility_test.go verifies byte-identical JSON for unchanged contexts.
- Incomplete-result contracts: internal/report/incomplete_scan_test.go verifies JSON, SARIF, Text, Markdown, GitHub annotations and HTML. cmd/buildveil/incomplete_scan_exit_test.go verifies exit code 2 even with --fail-on none.
- Logical accounting limitations are documented in README.md and the report formats, including pruned directories, metadata and the distinction from actual builder transfer bytes.
- Cross-platform evidence: CI run [50268018972](https://github.com/MrV3nomous/buildveil/actions/runs/50268018972). Product integration run [50268019184](https://github.com/MrV3nomous/buildveil/actions/runs/50268019184). Both passed on commit 2b9cc25.

**Scope note:** BuildKit parity evidence covers the committed representative fixture. It does not establish complete Docker, BuildKit or Moby compatibility; that remains subject to the separate compatibility gates.

### 1.3 Dockerfile COPY and ADD analysis

- [x] Define the exact Dockerfile grammar and flag coverage supported by Buildveil.
- [x] Test shell-form and JSON-form instructions.
- [x] Test multiple sources, wildcards and directory copies.
- [x] Test supported flags and variable expansion.
- [x] Test stage references and named build contexts.
- [x] Test remote ADD sources and other non-local sources.
- [x] Test escape directives, continuations and heredocs.
- [x] Test excluded, missing and parent-directory sources.
- [x] Differentially validate representative COPY/ADD source cases against actual BuildKit behaviour.
- [x] Ensure unsupported or ambiguous instructions are reported as unresolved rather than incorrectly classified as safe.

**Exit criterion:** representative supported source-resolution cases agree with committed BuildKit fixtures. The documentation accurately describes unsupported syntax.

**Recorded evidence — Buildveil commit 3c43e91:**

- Parser implementation and source analysis: `internal/dockerfile/analyze.go`.
- Parser and source-resolution regression tests: `internal/dockerfile/analyze_test.go`.
- Tests cover shell-form and JSON-form instructions, JSON arrays after COPY/ADD flags, multiple source arguments, wildcards, directory sources, continuations, escape directives and heredocs.
- Supported option boundaries are tested for COPY (`--from`, `--chown`, `--chmod`, `--exclude`, `--link`, `--parents`) and ADD (`--chown`, `--chmod`, `--checksum`, `--exclude`, `--link`, `--keep-git-dir`, `--unpack`).
- Dynamic or remote sources, stage references, named-context/image references, unknown options and malformed options are reported as `UNCHECKED` rather than incorrectly treated as verified local sources.
- Scanner findings and report output: `internal/scan/scan.go`, `internal/scan/scan_test.go`, `internal/report/render.go` and `internal/report/render_test.go`. Unresolved source checks produce medium-severity findings and are surfaced across supported report formats.
- Real BuildKit validation: `.github/workflows/integration.yml` creates a representative Dockerfile, verifies Buildveil's source classifications, builds it with Docker BuildKit and checks the resulting image contents.
- The integration job also exercises the existing Buildx inventory comparison and real Docker Compose resolution/build.

**CI evidence:**

- CI: [50290206688](https://github.com/MrV3nomous/buildveil/actions/runs/50290206688) — all five jobs passed, including Windows, Ubuntu, macOS, race tests and JavaScript checks.
- Product integration: [50290206679](https://github.com/MrV3nomous/buildveil/actions/runs/50290206679) — all three jobs passed. The `docker-buildkit-compose` job explicitly passed the `Validate COPY/ADD source analysis against Docker BuildKit` step.
- Commit: [3c43e91](https://github.com/MrV3nomous/buildveil/commit/3c43e911a7322466125a6487579e035652aad1f1).

**Scope note:** Buildveil resolves local build-context sources. It does not execute Dockerfile instructions to resolve stages, named contexts or images, expand build arguments, or download remote sources. These cases remain `UNCHECKED`. Recognizing an option boundary does not mean the full semantics of that option are validated. The BuildKit integration fixture demonstrates representative agreement and image output, not complete Dockerfile or BuildKit conformance.

### 1.4 Filesystem and scan-boundary security

- [ ] Retain rooted filesystem access for context traversal and file reads.
- [ ] Test symlink escapes, replacement races and unsupported filesystem entries.
- [ ] Test concurrent file and directory mutation.
- [ ] Test private temporary-file creation and cleanup.
- [ ] Test rooted remediation writes and atomic rename behaviour.
- [ ] Run relevant filesystem security tests on Windows and Unix platforms.
- [ ] Document mount-point traversal and concurrent in-place mutation limitations.
- [ ] Ensure a failed or incomplete safety check never silently becomes a successful complete scan.

**Exit criterion:** supported filesystem operations remain contained within the intended root, and documented limitations are not presented as protections.

### 1.5 Secret detection and redaction

- [ ] Maintain positive and negative test fixtures for every supported detector.
- [ ] Test credential assignments, access-key patterns, private-key headers, bearer tokens, JWT-like values and entropy candidates.
- [ ] Test multiline content, NUL separators, encoding edge cases and large files.
- [ ] Test false-positive-prone examples such as templates and placeholders.
- [ ] Verify matched secret values never appear in normal text, JSON, SARIF, Markdown, HTML, GitHub annotations, logs or errors.
- [ ] Verify baselines and suppressions never expose matched content.
- [ ] Document detection as heuristic, not proof that a context contains no secrets.

**Exit criterion:** all report surfaces preserve redaction, known detector fixtures behave as intended, and the product makes no guarantee of detecting every credential.

### 1.6 Policy and CI enforcement

- [ ] Test every severity threshold and its process exit code.
- [ ] Test strict mode, policy configuration, invalid configuration and unknown fields.
- [ ] Test baselines, stable fingerprints and suppressions.
- [ ] Verify suppressed findings are reported consistently across text and machine-readable formats.
- [ ] Verify remediation does not silently bypass configured policy.
- [ ] Test incomplete scans and tool failures in CI scenarios.
- [ ] Document exit-code and failure-threshold behaviour.

**Exit criterion:** policy decisions and process exit codes are deterministic and consistent across supported commands and platforms.

---

## 2. P1 — Reports, Compose and security integrations

### 2.1 Report format validation

- [ ] Validate SARIF output against the official SARIF 2.1.0 schema.
- [ ] Upload an actual Buildveil SARIF report to GitHub Code Scanning in a controlled test repository.
- [ ] Validate JSON report structure and schema-version behaviour.
- [ ] Test Markdown and HTML output with special characters, paths and redacted findings.
- [ ] Test GitHub annotation escaping and multiline content.
- [ ] Verify report output is preserved when a configured failure threshold is reached.
- [ ] Decide and document the compatibility policy for public report schemas.

**Exit criterion:** supported formats validate, and SARIF is accepted by GitHub Code Scanning.

### 2.2 Compose correctness

- [ ] Test multiple Compose files and overlay precedence.
- [ ] Test environment interpolation and variable precedence.
- [ ] Test relative and absolute build contexts.
- [ ] Test inline Dockerfiles and additional named contexts.
- [ ] Test build arguments containing secret-like values.
- [ ] Test unsupported, remote and service-based contexts.
- [ ] Verify Compose failures and malformed output fail closed.
- [ ] Test against pinned real Docker Compose versions.

**Exit criterion:** supported Compose cases match the resolved configuration from the actual Compose CLI. Skipped or unresolved contexts are clearly identified.

### 2.3 External scanner integrations

Test the actual upstream executables, not only mocked command output.

- [ ] Trivy filesystem/context scanning.
- [ ] Trivy image scanning.
- [ ] Dockle image checks.
- [ ] Docker Scout vulnerability and SBOM workflows.
- [ ] dive image efficiency checks.
- [ ] Hadolint Dockerfile linting.
- [ ] Docker Buildx checks.
- [ ] Syft SBOM generation.
- [ ] Controlled CLI pass-through for DockSec, DockerDNA and Docker Doctor.

For each supported integration:

- [ ] Pin a tested upstream version in reproducible tests.
- [ ] Test successful execution and representative findings.
- [ ] Test unavailable executables and configuration failures.
- [ ] Test timeouts and excessive output.
- [ ] Test malformed successful output.
- [ ] Verify exit-status propagation.
- [ ] Verify report normalization does not invent or silently discard important information.
- [ ] Document external installation, licensing, authentication and network requirements.

**Exit criterion:** each advertised adapter has at least one real-tool integration test and predictable failure behaviour. Anything not tested must be labelled accordingly.

### 2.4 SBOM validation

- [ ] Validate CycloneDX JSON against its official schema.
- [ ] Validate SPDX JSON against its official schema.
- [ ] Use representative fixtures with known packages and dependencies.
- [ ] Compare generated package inventories with the source image or filesystem fixture.
- [ ] Verify tool selection, unsupported formats and malformed output handling.
- [ ] Document that valid syntax does not prove complete package discovery.

**Exit criterion:** supported SBOM formats pass official schema validation and representative package-inventory checks.

---

## 3. P1 — Public interfaces and developer experience

### 3.1 Go API

- [ ] Create a standalone consumer project that imports the published Go package.
- [ ] Test public API usage without importing internal packages.
- [ ] Test success, cancellation, invalid input and error handling.
- [ ] Document API stability and compatibility guarantees.
- [ ] Verify versioned module installation and usage.

### 3.2 JavaScript and TypeScript SDK

- [ ] Install the published SDK in a separate Node.js project (npm publication is still pending).
- [x] Install the local SDK package in a separate Node.js consumer; verify eight runtime exports and a TypeScript NodeNext consumer. This does not replace the pending npm-registry consumer test.
- [ ] Test supported Node.js versions.
- [ ] Test JavaScript imports and TypeScript declarations.
- [ ] Test executable discovery and invocation.
- [ ] Test structured results, errors, cancellation and unsupported platforms.
- [ ] Document compatibility guarantees and installation requirements.

### 3.3 GitHub composite Action

- [ ] Test `MrV3nomous/buildveil@v0.2.5` from an independent consumer repository.
- [ ] Verify installation from the published tag.
- [ ] Test context, Dockerfile, severity threshold and report-path inputs.
- [ ] Test GitHub annotations.
- [ ] Test SARIF output and upload permissions.
- [ ] Test failing findings and preserved outputs.
- [ ] Document permissions and recommended version-pinning practices.

### 3.4 VS Code extension

- [x] Launch the packaged VSIX in a real VS Code extension host on Windows with VS Code 1.85.0 and 1.151.1.
- [x] Configure an explicit custom Buildveil executable path and invoke the real CLI from the installed extension.
- [x] Verify the multiline Dockerfile fixture, `.dockerignore` exclusion and resolved local `COPY` source through the CLI before the extension-host run.
- [ ] Verify PATH-based executable discovery.
- [x] Verify missing-executable behavior.
- [x] Open Context Explorer after a real CLI scan from the installed extension host.
- [x] Add renderer-level tests for summary metrics, findings, inventory decisions, COPY/ADD rows, path search, included/excluded filtering and incomplete-scan warnings.
- [x] Assert the installed Context Explorer renderer receives real scan output and exposes the expected summary, included/excluded paths, findings payload and COPY/ADD checks.
- [ ] Test security findings and Dockerfile source checks.
- [x] Execute unsaved ignore-file preview; verify the editor buffer remains unsaved, the original project file is unchanged and the temporary preview directory is removed.
- [x] Add renderer-level tests for preview included/excluded rows, findings, newly broken `COPY`/`ADD` sources and incomplete-comparison warnings.
- [x] Assert the installed ignore-preview renderer consumes a real comparison generated from the unsaved editor contents and reports the newly included path.
- [x] Test missing executables, invalid contexts and scanner failures.
- [x] Package the extension and install the generated VSIX into an isolated VS Code profile; verify activation from the installed extension directory.
- [x] Decision: publish the VS Code extension to the Marketplace; publisher registration and credentials remain prerequisites.
- [ ] Publish the VSIX to the VS Code Marketplace and verify the public listing and installation.
- [x] Document local VSIX packaging, installation, CLI prerequisite and VS Code 1.85.0+ requirement.

**Recorded local evidence — Windows, 2026-12-20:**

- The test runner packages the actual VSIX, installs it into an isolated profile and starts a real VS Code extension host.
- The test verifies the installed extension path, activation, all three command registrations, explicit CLI configuration, an actual Buildveil scan and Context Explorer opening.
- The ignore-preview test leaves the editor document unsaved, verifies its in-memory contents remain intact, verifies the original project file is unchanged and verifies temporary preview-directory cleanup.
- The complete installed-VSIX smoke suite passed locally on VS Code 1.85.0 and 1.151.1.
- Installed-host tests feed real CLI scan and ignore-comparison reports to the packaged renderers and assert summary/inventory data, finding and COPY/ADD payloads, newly included paths and unsaved-preview behavior. The fixture does not yet guarantee a non-empty security finding, so a positive real-finding rendering assertion remains open.
- Additional renderer-only tests use synthetic fixtures for search, filtering and edge states.
- The Ubuntu CI matrix passed for VS Code 1.85.0 and 1.151.1 on 2026-12-20; Windows local runs also passed both versions.
### 3.5 User-facing errors and first-run experience

- [ ] Replace misleading low-level errors with actionable user-facing messages.
- [ ] Ensure missing Dockerfiles are reported distinctly from unsafe filesystem entries.
- [ ] Review invalid context, permissions, missing tools and malformed configuration errors.
- [ ] Verify command help and examples against actual CLI behaviour.
- [ ] Ensure a new developer can complete a first scan using only the README.
- [ ] Clearly explain skipped integrations and incomplete results.

**Exit criterion:** independently usable public interfaces, predictable errors and a verified first-run experience.

---

## 4. P1 — Cross-platform distribution

- [x] Windows AMD64: published archive, checksum, version, help, scan and exit-code smoke tests passed.
- [ ] Windows ARM64: runtime validation on native or supported emulated hardware.
- [ ] Linux AMD64: download, checksum, version, help and scan.
- [ ] Linux ARM64: runtime validation on native or supported emulated hardware.
- [ ] macOS AMD64: download, checksum, version, help and scan.
- [ ] macOS ARM64: download, checksum, version, help and scan.
- [ ] Verify archive contents include required documentation and license files.
- [ ] Verify each published checksum.
- [ ] Verify release metadata and version strings.
- [ ] Verify clean installation and upgrade instructions.
- [x] Verify release automation publishes the expected six platform archives and checksums on the v0.2.5 tag.

**Exit criterion:** every published target has a documented runtime result. Cross-compilation alone does not count as runtime validation.

---

## 5. P2 — Product scope and documentation

- [ ] Review README installation instructions from a clean machine.
- [ ] Review every documented CLI example.
- [ ] Clearly separate native Buildveil features from external-tool adapters.
- [ ] Document supported Docker and BuildKit compatibility boundaries.
- [ ] Document remote-context limitations.
- [ ] Document secret-detection limitations.
- [ ] Document filesystem and snapshot limitations.
- [ ] Document report and public API compatibility policies.
- [ ] Review SECURITY.md and vulnerability-reporting instructions.
- [ ] Review license and third-party dependency notices.
- [ ] Update the competitive parity register to reflect actual completed evidence.
- [ ] Ensure no unsupported security guarantee or unverified feature claim remains.

---

## 6. Explicit v1.0 non-goals

These features are not required to declare Buildveil 1.0 complete:

- Container runtime and host-security auditing.
- An organisation-wide hosted policy-management service.
- Native reimplementation of Trivy, Dockle, Syft, Docker Scout or other upstream products.
- VEX and complete vulnerability lifecycle management.
- Registry provenance, signature verification and a comprehensive supply-chain trust score.
- Full parity with every feature of adjacent commercial security platforms.

These may be considered in future releases. Their absence must not be hidden when describing the product.

---

## 7. Final v1.0 release gate

Buildveil 1.0 may be declared ready only when:

- [ ] All P0 core correctness and security gates pass.
- [ ] Supported report formats pass their relevant validation.
- [ ] Advertised integrations have documented real-tool test evidence.
- [ ] SBOM formats meet their declared validation scope.
- [ ] Go and JavaScript public APIs have independent consumer tests.
- [ ] GitHub Action has passed an independent consumer test.
- [x] Installed-VSIX extension-host smoke tests pass locally on Windows with VS Code 1.85.0 and 1.151.1.
- [ ] Assert rendered data against real scans inside the installed Extension Host.
- [x] Cover missing-executable, invalid-context and scanner-error paths locally on Windows.
- [x] Pass the Ubuntu VSIX CI matrix for VS Code 1.85.0 and 1.151.1.
- [ ] All six published platform/architecture targets have runtime evidence.
- [ ] README and security documentation accurately reflect delivered behaviour.
- [ ] Competitive parity register has been updated.
- [ ] All known limitations and non-goals are documented.
- [x] Final release CI and product integration workflows pass on the v0.2.5 release commit.
- [ ] Release artifacts and checksums are independently verified.

## Release discipline

1. Do not add major features merely to fill the time between releases.
2. Fix correctness and security issues before expanding scope.
3. Every completed gate must link to reproducible evidence.
4. Do not claim full Docker compatibility without differential evidence.
5. Do not claim an external integration is fully validated because a mock test passes.
6. Do not equate successful compilation with runtime validation.
7. Keep the v0.2.x release stable while preparing v1.0.
8. Update this document whenever a gate is completed, deferred or deliberately removed.

**Definition of done:** Buildveil 1.0 is a dependable, independently verifiable Docker build-input security tool whose advertised capabilities and limitations match its actual behaviour.

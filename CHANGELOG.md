# Changelog

## Unreleased

- Stabilized the installed-VSIX CI runner on legacy VS Code 1.85.0 with headless Electron launch flags.
- Updated the README and detailed guide to use the coordinated v0.2.7 release examples and downloads.
- Aligned the JavaScript SDK and VS Code extension package manifests for the coordinated v0.2.7 release.
- Added a reproducible workflow to package and attach the SDK tarball and VSIX to the GitHub Release, with explicitly gated optional registry publication.
- Kept branch-reference GitHub Action execution on the latest published CLI version while preparing a new release.
- Updated release and v1.0 readiness documentation with completed v0.2.5 CI, integration and publication evidence.

## 0.2.5 - 2026-12-20
- Added installed-VSIX integration tests that package and install the actual VS Code extension, verify installed-path activation and all three commands, invoke the local CLI, open Context Explorer and exercise unsaved ignore-file preview.
- Verified the installed-VSIX smoke suite locally on Windows with VS Code 1.85.0 and 1.151.1; configured an Ubuntu CI matrix for both versions.
- Added a persistent VS Code runtime download cache and retryable temporary-directory cleanup for reliable repeated integration runs on Windows.
- Added explicit activation for the unsaved ignore-preview command and excluded extension test sources from VSIX packaging.
- Restricted the JavaScript SDK package contents to its runtime, declarations, README and MIT licence.
- Added the ESM-specific `index.d.mts` declaration entry and package exports for TypeScript NodeNext consumers.
- Resolved CLI version output from Go build metadata when no linker version is supplied, avoiding a stale hard-coded development version.
- Expanded extension installation, command, compatibility and testing documentation.
- Corrected the installed-VSIX fixture to use real multiline Dockerfile and ignore inputs; the integration test now asserts the excluded path, valid COPY source and complete fixture scan. Added Context Explorer rendering/filter tests and an incomplete-comparison warning.
- Bare `buildveil` now scans the current directory; scan flags can be passed without the explicit `scan` subcommand.

## 0.2.4 - 2026-12-18

- Redacted credential-bearing Dockerfile `COPY`/`ADD` source values, remote URL user information and recognized sensitive query parameters before report serialization; removed raw `--from` references from unresolved-source reasons.
- Content-scanned included root and Dockerfile-specific ignore metadata under the configured per-file limit; oversized metadata now makes the scan incomplete.
- Expanded generic credential detection for quoted JSON keys, plain token/secret assignments, passphrase/passcode values and encrypted private-key headers.
- Made Compose inline Dockerfile unresolved source checks produce the same medium-severity finding as ordinary Dockerfile scans.
- Fixed ignore-impact comparisons for descendants omitted by pruned directories and made `UNCHECKED` source transitions count as newly unresolved.
- Bound CLI ignore-file remediation and required-ignore policy checks to the scan-time context and ignore-file snapshots, including content digests; added rooted replacement, permission-preservation and mutation regression tests.
- Preserved trailing directory separators in newly suggested ignore rules while still deduplicating equivalent slash-delimited rules.
- Changed the ignore-impact comparison's pruned-directory lookup to use indexed sets rather than scanning all pruned directories for every path.
- Removed the SDK declaration's implicit dependency on the ambient `NodeJS` type namespace.

## 0.2.3 - 2026-12-17

- Added real Docker Engine, BuildKit, Compose and composite GitHub Action smoke-test workflows.
- Added GoReleaser snapshot validation before tagged releases.
- Pinned GitHub Actions dependencies to verified full commit SHAs.
- Allowed the composite Action to install Buildveil from a full commit SHA for reproducible integration testing; the published release tag remains the default.
- Included README, license, changelog and security policy files in release archives.
- Anchored context traversal, inventory-relative content reads, Trivy staging and project metadata reads to Go `os.Root` directory handles; added file and directory snapshot checks to reject replacement during a scan.
- Made private-file writes create missing parent directories beneath rooted handles and perform the final rename relative to the opened destination directory.
- Raised the minimum Go version to 1.25 for root-relative atomic rename support and aligned CI, release builds and the GitHub Action default.
- Documented filesystem limitations: `os.Root` prevents symlink escapes but does not prevent mount-point traversal or provide an immutable snapshot against concurrent in-place writes.
- Fixed automatic `.dockerignore` remediation to preserve the existing LF, CRLF or CR newline convention instead of rewriting Windows files with LF.
- Fixed insertion around a trailing newline so new ignore rules are not preceded by an artificial blank line.
- Added exact-byte regression tests for CRLF and LF preservation, including a second-run no-op/idempotency check.

## 0.2.2 - 2026-12-16

- Hardened policy enforcement so required Dockerfile controls fail at the configured CI threshold and their findings can be baselined consistently.
- Fixed Compose baseline suppression reporting so JSON service and additional-context results agree with the combined report.
- Applied configured context byte and file-count budgets to drift scans.
- Made secret scanning resilient to NUL-byte separators and avoided filename-only alerts for conventional environment-template files while continuing to inspect their contents.
- Fixed remediation suggestions to ignore baseline-suppressed findings and normalize CRLF comparisons, including Dockerfile-specific ignore-file names.
- Corrected Dockerfile source matching for context-root copies, excluded parent directories and case-insensitive remote `ADD` sources; hardened parser handling for escape directives, continuations and heredocs.
- Improved scanner inventory completeness handling and bounded filesystem traversal; marked selected Dockerfiles as inspected in the inventory.
- Hardened AI report schema validation and external-tool severity normalization.
- Enforced the scanner-supported 64 MiB per-file ceiling in policy configuration so configured limits cannot exceed runtime capabilities.
- Corrected HTML active-finding counts and preserved GitHub Action report outputs when a scan exits on findings.

## 0.2.1 - 2026-12-16

- Made Compose resolver tests independent of the local Docker installation by injecting a deterministic Compose command runner into test fixtures.
- Kept production Compose resolution delegated to `docker compose config --format json` with bounded output and a timeout.
- Made npm package inventory path validation platform-independent, rejecting POSIX absolute paths, Windows drive paths, UNC paths and traversal paths on every operating system.
- Added regression coverage for Compose command construction and cross-platform npm path validation.

## 0.2.0 - 2026-12-16

- Added context inventories, ignore-rule explanations, size accounting and context budgets.
- Added diagnostics for unused and shadowed ignore rules.
- Added Dockerfile `COPY`/`ADD` source checks and built-in Dockerfile diagnostics.
- Added Compose service, inline Dockerfile and local additional-context analysis.
- Added Git/Docker/npm packaging-boundary drift checks.
- Added JSON policy configuration, severity thresholds, finding fingerprints, baselines and suppressions.
- Added dry-run and apply modes for suggested `.dockerignore` changes.
- Added proposed ignore-file comparison with inventory, finding and `COPY`/`ADD` regression analysis.
- Added text, JSON, SARIF, Markdown, HTML and GitHub annotation reporting.
- Added optional Hadolint, Docker Buildx, Trivy, Dockle, Docker Scout, dive and Syft integrations, plus controlled CLI pass-through for DockSec, DockerDNA and Docker Doctor.
- Added CycloneDX and SPDX SBOM generation through installed external tools.
- Added opt-in AI remediation guidance for Ollama, OpenAI, Anthropic and Google Gemini using only redacted rule metadata.
- Added a VS Code extension with context explorer and unsaved ignore-file impact preview, plus a VSIX package.
- Added public Go and JavaScript/TypeScript APIs, a GitHub composite Action, and a Buildveil agent skill.
- Hardened policy parsing against unknown fields, invalid limits and trailing data.
- Expanded test coverage for Compose, adapters, drift checks, policy validation and ignore-impact simulation.

## 0.1.0 - 2026-12-16

- Added local Docker build-context scanning.
- Added ordered ignore rules and Dockerfile-specific ignore-file precedence.
- Added separate Dockerfile inspection.
- Added credential-pattern, sensitive-filename and entropy findings.
- Added redacted text, JSON and SARIF output.
- Added strict CI exit behavior.
- Added cross-platform CI and GoReleaser release configuration.
- Documented Docker compatibility boundaries and staged engineering roadmap.

# Competitive feature parity register

This register tracks features documented by the direct build-context auditors and adjacent Docker-security tools reviewed for Buildveil 0.2.0. A feature is not considered complete merely because a command or adapter exists. External CLI pass-through is explicitly an integration gateway, not proof that Buildveil reimplements or natively provides the upstream product.

Status meanings:

- **Implemented**: Buildveil has an implementation and local automated tests for the documented behavior.
- **External adapter**: Buildveil orchestrates a separately installed product. Fixture tests exist, but the underlying executable and its complete behavior are not bundled by Buildveil.
- **Partial**: Common cases are implemented; edge cases, upstream conformance or full integration validation remain.
- **Not implemented**: No equivalent capability is currently delivered.

## Direct build-context auditors

| Capability | Buildveil 0.2.0 | Remaining evidence or limitation |
|---|---|---|
| Local build-context inventory | Implemented | Logical filesystem view, not an immutable Docker archive snapshot |
| Included and excluded paths | Implemented | Validate edge cases against Docker/BuildKit |
| Included/excluded bytes and file totals | Implemented | Logical file sizes, not exact transfer bytes or tar overhead |
| Largest files and directories | Implemented | Verify against large monorepo fixtures |
| Per-path matching-rule explanation | Implemented | Matcher semantics still need complete Moby conformance |
| Dockerfile-specific ignore precedence | Implemented | Nested context and Dockerfile combinations need Docker differential tests |
| Ordered negation and common glob rules | Partial | Complete Moby `patternmatcher` differential/conformance suite not yet passed |
| Unused and shadowed ignore rules | Partial | Static diagnostics can be expanded and false-positive tested |
| Secret-looking filename checks | Implemented | Heuristic path rules; false positives and unseen patterns remain possible |
| File-content secret detection | Implemented | Finite pattern set; no scanner proves absence of credentials |
| Shannon entropy detection | Implemented | Heuristic; benign high-entropy values can trigger findings |
| Context size and file-count thresholds | Implemented | Logical accounting and filesystem race limits apply |
| Dockerfile `COPY`/`ADD` source checks | Partial | Common forms; full Dockerfile/BuildKit grammar, all flags, globs and remote forms not modelled |
| Compose service build contexts | Implemented | Resolution delegates to installed Docker Compose |
| Compose overlays and interpolation | External adapter | Uses `docker compose config`; behavior depends on installed Compose version/environment |
| Compose inline Dockerfiles | Implemented | Unit fixtures cover common cases |
| Local additional/named contexts | Implemented | Remote and service-based contexts are identified but not downloaded |
| Path/rule explanation in terminal and JSON | Implemented | Stable report schema is versioned but not yet semver-guaranteed |
| Proposed ignore-file comparison | Implemented | Checks inventory, findings and `COPY`/`ADD` regressions; not a full builder proof |
| Ignore suggestions and dry-run | Implemented | Suggested rules are heuristic and must be reviewed |
| Apply suggested ignore fixes | Implemented | Re-scans after writing; semantic build validation remains the user's responsibility |
| Context baseline and suppressions | Implemented | No expiry, owner metadata or review workflow yet |
| JSON policy and severity thresholds | Implemented | No policy registry or organisation-level policy service |
| Git/Docker ignore drift | Partial | Local Git checks; full Git ignore static analysis is not implemented |
| Git/npm packaging drift | Partial | Uses installed Git and `npm pack`; npm workspace and package edge cases remain |
| Markdown and JSON output | Implemented | Schema validation and compatibility guarantees can be strengthened |
| SARIF 2.1.0 output | Partial | JSON structure tests exist; official OASIS schema and GitHub code-scanning ingestion not yet validated |
| GitHub workflow annotations | Implemented | Annotation escaping tests exist; live GitHub Actions run still required |
| GitHub Action | Implemented | Released at v0.2.5 and exercised in a repository-local consumer smoke workflow; independent consumer-repository verification remains open |
| TypeScript/JavaScript public API | Implemented | SDK methods and declarations are tested; compatibility contract is not semver-guaranteed |
| Public Go scan API | Implemented | Semver compatibility contract is not yet established |
| Interactive HTML context report | Implemented | Generated report, not a live project workspace |
| VS Code context explorer | Partial | Installed-VSIX smoke tests pass locally on Windows with VS Code 1.85.0 and 1.151.1; renderer unit tests cover summary, findings, inventory decisions, COPY rows and filtering; full installed-host UI assertions and Ubuntu CI execution remain |
| Unsaved `.dockerignore` impact preview | Partial | Installed extension-host test verifies unsaved preview, unchanged editor/project file and temporary-directory cleanup on Windows; renderer tests cover comparison rows and incomplete warnings; full installed-host result assertions and Ubuntu CI remain |

## Adjacent Docker and container-security tools

| Capability | Buildveil 0.2.0 | Remaining evidence or limitation |
|---|---|---|
| Dockerfile best-practice checks | Partial | Built-in checks cover selected rules, not the full Hadolint catalogue |
| ShellCheck analysis of Dockerfile `RUN` | External adapter | Requires installed Hadolint; real-tool E2E test not run in this environment |
| Docker Buildx native checks | External adapter | Requires installed Docker Buildx; real-tool E2E test not run in this environment |
| Image vulnerability scanning | External adapter | Trivy and Docker Scout adapters; registry/database setup is external |
| Image secret scanning | External adapter | Trivy image scanner; real-tool E2E test not run here |
| Filesystem/context vulnerability and secret scanning | External adapter | Trivy scans staged included regular files only; staging and parser tests exist |
| Image misconfiguration scanning | External adapter | Trivy |
| Licence analysis | External adapter | Trivy |
| CIS Docker Benchmark checks | External adapter | Dockle; depends on installed version and its rule catalogue |
| Image layer inspection and wasted-space analysis | External adapter | dive CI mode |
| Image CVE and multi-stage analysis | External adapter | Docker Scout SARIF adapter |
| SBOM generation in CycloneDX JSON | External adapter | Syft, Trivy or Docker Scout; full official schema validation remains |
| SBOM generation in SPDX JSON | External adapter | Syft or Trivy/Docker Scout where supported; full official schema validation remains |
| SBOM semantic package completeness | Not implemented | Format identity and JSON validity are checked, not complete semantic validation |
| Severity policies, baselines and suppressions | Implemented | Basic local policy/baseline model; no organisation-wide waiver governance |
| Security reports in SARIF/JSON/Markdown/HTML | Implemented | External reports are normalized; complete scanner metadata may not be preserved |
| AI-assisted security explanations | Implemented | Optional Ollama/OpenAI/Anthropic/Google Gemini; sends only counts and rule/severity/line metadata |
| AI-assisted remediation guidance | Implemented | Advisory text only; no autonomous code edits or execution |
| Supply-chain risk scoring | Partial | Transparent severity and digest-reference heuristic score; registry trust, provenance, signature and complete supply-chain scoring are not implemented |
| VEX and image-policy workflows | Not implemented | Docker Scout is currently used for CVE/SBOM workflows only |
| Container runtime/host security auditing | Not implemented | Outside current Buildveil scope |
| External CLI pass-through for DockSec, DockerDNA and Docker Doctor | Implemented gateway | `buildveil tool NAME ...` forwards arguments and exit status to the separately installed executable; this is not native implementation or normalized reporting |
| External CLI pass-through for Trivy, Dockle, Hadolint, dive, Syft and Docker | Implemented gateway | `buildveil tool NAME ...` forwards arguments and exit status (`docker-scout` and `docker-buildx` aliases prepend the corresponding Docker CLI subcommand); integrated workflows are separately listed above |
| Google Gemini remediation provider | Implemented | Local HTTP fixture tests pass; no live provider credentials or external request was used |

## Release gates before claiming full parity

1. Pass Moby ignore matcher conformance and differential tests on Linux, macOS and Windows.
2. Validate context inventories and `COPY`/`ADD` resolution against real Docker/BuildKit fixtures, including every supported BuildKit flag and glob behavior.
3. Validate Compose edge cases and remote-context reporting against the supported Compose specification.
4. Run pinned versions of Trivy, Dockle, Docker Scout, dive, Hadolint, Buildx and SBOM generators against real fixtures in CI.
5. Validate SARIF against the official schema and upload a real report to GitHub code scanning.
6. Validate CycloneDX and SPDX output against official schemas and representative package inventories.
7. Expand installed-VSIX extension-host tests across Windows and Linux; assert webview inventory/search data and missing-executable, invalid-context and scanner-error behavior.
8. Complete cross-platform runtime testing; cross-compilation alone is not runtime validation.
9. Close remaining capability gaps in the tables above before marking all competitor features complete.
10. Test the TypeScript SDK, VS Code extension and external CLI gateway against published upstream versions and supported operating systems.

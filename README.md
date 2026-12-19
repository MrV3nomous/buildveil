# Buildveil

**Know what enters your Docker build. Stop what shouldn't.**

Buildveil is a local-first Docker build-input and container-security workbench. It inventories local build contexts, explains Docker ignore decisions, scans included files for credential exposure, validates Dockerfile sources, audits Compose builds, compares packaging boundaries, and can orchestrate installed image-security tools.

> **Public testing release — v0.2.4.** Buildveil is open for hands-on evaluation. Start with the [prebuilt downloads](https://github.com/MrV3nomous/buildveil/releases/tag/v0.2.4), try it against a non-sensitive Docker project, and share reproducible feedback through [bug reports](https://github.com/MrV3nomous/buildveil/issues/new?template=bug_report.yml) or [feature requests](https://github.com/MrV3nomous/buildveil/issues/new?template=feature_request.yml). Do not submit real credentials, private source code, or sensitive scan output.

The current feature-by-feature implementation status and parity gates are tracked in [docs/COMPETITIVE_PARITY.md](docs/COMPETITIVE_PARITY.md). Buildveil is a security aid, not a proof that a build or image is safe. Its Docker ignore matcher is differentially tested against a pinned Moby `patternmatcher` v0.6.1 corpus, effective included-path-set fixtures and directory-pruning cases on Linux, macOS and Windows. This is bounded evidence, not certification against the complete Moby, Docker or BuildKit conformance suites. Several broad security capabilities are adapters around separately installed tools rather than scanners implemented inside Buildveil.

## What is in this release

### Build-context auditing

- Local context inventory with included/excluded state, paths, file types, logical byte counts and ignore-rule decisions.
- Ordered ignore rules, negation, common glob forms, BOM handling, Dockerfile-specific ignore-file selection and per-path explanations.
- Included/excluded size totals, largest files and directories, file-count and context-size budgets.
- Informational diagnostics for unused ignore rules and warning diagnostics for rules that matched paths but never determined the final decision.
- Sensitive-path checks and content inspection for selected credential patterns, private-key headers, generic credential assignments, bearer tokens, JWT-like values and high-entropy candidates.
- Redacted results: matched secret values and file contents are not included in Buildveil findings.
- Explicit incomplete-scan reporting for oversized files, symlinks and unsupported filesystem entries.
- Dockerfile `COPY`/`ADD` source analysis against the local build context, including multiple sources, wildcards, directory paths and recognized option boundaries. Results distinguish validated local sources, excluded sources, missing sources, Docker build metadata and unresolved sources. Credential-bearing source URLs and recognized token-like values are sanitized before report output.
- Dry-run and approved `.dockerignore` suggestions. Fixes are re-scanned and results reported after writing.
- Ignore-file impact comparison: see newly included/excluded files, newly exposed findings and newly broken `COPY`/`ADD` sources before adopting a proposed file.

### Dockerfile and Compose analysis

- Built-in Dockerfile checks for selected security and best-practice issues.
- Optional Hadolint execution and Docker Buildx `--check` integration.
- Compose service build-context discovery using `docker compose config --format json`.
- Compose overlays, service contexts, local additional contexts, inline Dockerfiles and secret-like build arguments.
- Remote or service-based contexts are identified but are not downloaded or fully reconstructed.

### Cross-ecosystem drift

- Git ignored-but-Docker-included paths.
- Sensitive-looking files already tracked by Git despite ignore rules.
- npm package files included despite Git ignore rules, using `npm pack --dry-run --json --ignore-scripts`.
- Uses local Git and npm executables when available; unavailable boundary checks are reported as warnings.

### Image security and SBOM integrations

Buildveil can invoke installed external tools and normalize supported findings into Buildveil reports:

| Tool | Integration |
|---|---|
| Trivy | Image vulnerability, secret, misconfiguration and licence scanning |
| Dockle | Image hygiene and CIS Docker benchmark checks |
| Docker Scout | Image CVE findings through SARIF output |
| dive | Image layer efficiency gate |
| Hadolint | Dockerfile and `RUN` shell linting |
| Docker Buildx | Native Docker build checks without executing the build |
| Syft | CycloneDX and SPDX SBOM generation |
| DockSec | Full upstream DockSec workflows through controlled CLI pass-through |
| DockerDNA | Full upstream DockerDNA workflows through controlled CLI pass-through |
| Docker Doctor | Full upstream Docker Doctor workflows through controlled CLI pass-through |
| Trivy / Docker Scout | SBOM generation where supported by the installed CLI |

These tools must be installed separately. Buildveil does not bundle them, and their own licensing, registry access, network use, authentication and database update requirements still apply. `buildveil tools` lists locally detected integrations.

### Reports and automation

- Text, JSON, SARIF 2.1.0, Markdown, HTML and GitHub Actions workflow-command output where supported by the command.
- Self-contained HTML report with inventory search and included/excluded filtering.
- CI severity thresholds, rule suppressions, JSON policy configuration, stable finding fingerprints and baselines.
- Go library entry point under `pkg/buildveil` for local context scans.
- VS Code extension with interactive context inventory and unsaved `.dockerignore` change preview.
- Linux, macOS and Windows build configuration; amd64 and arm64 release configuration.

## Install

Download the archive for your operating system and CPU architecture from the [v0.2.4 release](https://github.com/MrV3nomous/buildveil/releases/tag/v0.2.4). Each release includes a SHA-256 checksum file.

| Platform | Archive |
|---|---|
| Windows x64 | `buildveil_0.2.4_windows_amd64.zip` |
| Windows ARM64 | `buildveil_0.2.4_windows_arm64.zip` |
| macOS Intel | `buildveil_0.2.4_darwin_amd64.tar.gz` |
| macOS Apple silicon | `buildveil_0.2.4_darwin_arm64.tar.gz` |
| Linux x64 | `buildveil_0.2.4_linux_amd64.tar.gz` |
| Linux ARM64 | `buildveil_0.2.4_linux_arm64.tar.gz` |

### Windows (PowerShell, x64 example)

```powershell
$version = "0.2.4"
$asset = "buildveil_${version}_windows_amd64.zip"
$base = "https://github.com/MrV3nomous/buildveil/releases/download/v$version"

Invoke-WebRequest -Uri "$base/$asset" -OutFile $asset
Invoke-WebRequest -Uri "$base/checksums.txt" -OutFile "checksums.txt"

$line = Get-Content .\checksums.txt | Where-Object { $_ -match ([regex]::Escape($asset) + '$') } | Select-Object -First 1
if (-not $line) { throw "Archive checksum not found." }
$expected = ($line -split '\s+')[0].ToLowerInvariant()
$actual = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA-256 checksum mismatch." }

Expand-Archive -LiteralPath $asset -DestinationPath .\buildveil -Force
.\buildveil\buildveil.exe version
.\buildveil\buildveil.exe scan .
```

### Linux (x64 example)

```sh
version=0.2.4
asset="buildveil_${version}_linux_amd64.tar.gz"
base="https://github.com/MrV3nomous/buildveil/releases/download/v${version}"

curl -fLO "$base/$asset"
curl -fLO "$base/checksums.txt"
grep -E "[[:space:]]${asset}\$" checksums.txt | sha256sum -c -
tar -xzf "$asset"
./buildveil version
./buildveil scan .
```

For other platforms, select the matching archive in the table and verify it against `checksums.txt` before extracting. The release archives contain the CLI and the accompanying README, licence, changelog and security policy.

### Build from source

Requires Go 1.26 or newer. CI currently validates Go 1.26.x and 1.27.x. Filesystem access is anchored with Go’s `os.Root`; this prevents symlink escapes but does not make a concurrently modified build context an immutable snapshot.

```sh
git clone https://github.com/MrV3nomous/buildveil.git
cd buildveil
go test ./...
go build -trimpath -o buildveil ./cmd/buildveil
```

Buildveil's core Go module currently has no third-party Go runtime dependencies.

## Commands

### Quick scan

From a project directory containing a root Dockerfile, simply run:

```sh
buildveil
```

Buildveil scans the current directory. This is equivalent to `buildveil scan .`.

Scan options can also be passed directly:

```sh
buildveil --format json
```

To scan another directory, use `buildveil scan PATH`. Run `buildveil --help` for scan options or `buildveil help` for the complete command list.

### Scan a build context

```sh
buildveil scan .
buildveil scan . --format json
buildveil scan . --format sarif > buildveil.sarif
buildveil scan . --format html > buildveil-report.html
buildveil scan . --list all
buildveil scan . --explain .env
buildveil scan . --max-context-size 104857600 --max-files 10000 --fail-on medium
buildveil scan . --trivy --format sarif > buildveil-trivy.sarif
```

Common options:

| Option | Purpose |
|---|---|
| `--file` | Dockerfile path relative to context; defaults to `Dockerfile` |
| `--format` | `text`, `json`, `sarif`, `markdown`, `html` or `github` |
| `--max-file-size` | Maximum bytes content-scanned in an individual file |
| `--max-context-size` | Maximum included logical bytes, including Dockerfile/ignore metadata; `0` disables it |
| `--max-files` | Maximum included non-directory entries, including metadata and symlink/special entries; `0` disables it |
| `--list` | Print `included`, `excluded` or `all` paths |
| `--explain` | Explain every matching ignore rule for a path |
| `--config` | Load a JSON policy file |
| `--baseline` / `--write-baseline` | Suppress or record stable finding fingerprints |
| `--ignore` | Suppress a finding rule identifier; repeatable |
| `--fix` | Apply suggested ignore entries with context-rooted writes, then re-scan; aborts if the scanned root or ignore-file snapshot changed |
| `--dry-run` | Preview `--fix` changes without writing |
| `--trivy` | Run the installed Trivy filesystem scanner against staged included regular files |
| `--fail-on` | `none`, `info`, `low`, `medium`, `high` or `critical` |

**Inventory accounting:** Included and excluded totals count observed non-directory entries. An ignored directory may be pruned without traversing its descendants; those unvisited descendants are therefore not included in excluded totals. Logical byte totals sum filesystem-reported entry sizes and include Dockerfile and ignore-file metadata. They are not estimates of compressed context size or actual bytes transferred to a Docker builder. `--max-files` counts included non-directory entries, including metadata and symlink/special entries.

### Compare a proposed ignore file

This command is read-only. Put the proposed file outside the build context when you do not want it counted in the inventory.

```sh
buildveil ignore compare . --ignore-file ../proposed.dockerignore
buildveil ignore compare . --ignore-file ../proposed.dockerignore --format markdown
```

### Audit Compose builds

```sh
buildveil compose . --file compose.yaml
buildveil compose . --file compose.yaml --file compose.production.yaml --format sarif
buildveil compose . --file compose.yaml --trivy
```

Compose resolution requires Docker Compose to be installed. Compose interpolation is resolved by the Compose CLI. Local contexts are scanned; remote contexts are reported as skipped rather than downloaded.

### Audit Git, Docker and npm ignore boundaries

```sh
buildveil drift .
buildveil drift . --format markdown --fail-on medium
```

Git checks require Git. npm package-boundary checks run when `package.json` and npm are available.

### Lint a Dockerfile

```sh
buildveil dockerfile lint .
buildveil dockerfile lint . --hadolint --buildx --format sarif
```

The built-in checks are a useful first pass, not a replacement for the full Hadolint rule set or Docker's complete Buildx check catalogue. `--hadolint` and `--buildx` invoke those separately installed tools.

Image scan reports include a transparent 0–100 heuristic risk score derived from scanner finding severities and whether the reference is pinned by digest. It is not a provenance, registry-trust or vulnerability-completeness guarantee.

### Scan an image

```sh
buildveil image scan my-app:latest
buildveil image scan my-app:latest --tool trivy --tool dockle --tool docker-scout --tool dive
```

### Generate an SBOM

```sh
buildveil sbom my-app:latest --tool syft --format cyclonedx-json
buildveil sbom my-app:latest --tool trivy --format spdx-json --output image.spdx.json
buildveil sbom my-app:latest --tool docker-scout --format cyclonedx-json
```

The selected SBOM tool must be installed. Buildveil checks basic format identity and JSON validity; it does not claim a full standards-schema certification of every generated document.

To run Trivy against the effective included context files (without scanning ignored paths), use `buildveil scan . --trivy`. This stages only included regular files into a private temporary directory, applies the per-file size limit and removes the staging directory after the scan. Trivy and its database/network configuration remain external dependencies.

### AI-assisted remediation guidance

Buildveil can request an advisory remediation review from a local Ollama model or an OpenAI, Anthropic or Google Gemini API. It reads a Buildveil JSON report and sends only aggregate counts plus finding rule identifiers, severities and line numbers. File paths, source content, matched values and raw finding messages are deliberately excluded. Cloud providers will still receive this redacted metadata; use the local provider when you want to keep the request on your machine.

```sh
buildveil scan . --format json > buildveil.json
buildveil ai explain --report buildveil.json --provider ollama --model qwen2.5-coder:7b --output remediation.md

$env:OPENAI_API_KEY = "your-key"
buildveil ai explain --report buildveil.json --provider openai --model gpt-4.1-mini --output remediation.md

$env:ANTHROPIC_API_KEY = "your-key"
buildveil ai explain --report buildveil.json --provider anthropic --model claude-model-name

$env:GOOGLE_API_KEY = "your-key"
buildveil ai explain --report buildveil.json --provider google --model gemini-2.5-flash
```

AI guidance is advisory. Buildveil does not execute generated commands or apply AI-generated changes. Review and test all recommendations. Provider credentials are read from `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` or `GOOGLE_API_KEY`; no key is required for Ollama.

### Inspect and invoke optional tools

```sh
buildveil tools
buildveil tools --format json
buildveil tool docksec --help
buildveil tool dockerdna --help
buildveil tool docker-doctor --help
buildveil tool docker-scout cves --help
buildveil tool docker-buildx build --check .
buildveil version
```

`buildveil tool NAME ...` passes arguments to an explicitly allowlisted, separately installed executable and returns its exit status. This provides one entry point for upstream products; it does not bundle them, reimplement them, normalise every output format or make their full feature sets native Buildveil capabilities. Use each upstream tool's own documentation, configuration, credentials and licence terms.

## GitHub Action

Buildveil provides a composite action. Pin the published release tag in your workflow; `v0.2.4` is the current testing release.

```yaml
name: Docker build-input security
on: [pull_request, push]

permissions:
  contents: read

jobs:
  buildveil:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - uses: MrV3nomous/buildveil@v0.2.4
        with:
          context: .
          fail-on: high
          format: github
```

For SARIF output, set `format: sarif`, then upload the reported file with GitHub's code-scanning upload action and the required `security-events: write` permission.

## Policy file

Policy files are JSON. Unknown fields and invalid thresholds are rejected.

```json
{
  "max_file_size_bytes": 4194304,
  "max_context_size_bytes": 104857600,
  "max_context_files": 10000,
  "fail_on": "high",
  "ignore_rules": [],
  "require_dockerignore": true,
  "require_non_root_user": true,
  "require_healthcheck": false,
  "deny_latest_tag": true
}
```

Use it with:

```sh
buildveil scan . --config buildveil.policy.json
```

## Exit codes

- `0`: completed and no finding reached the configured failure threshold.
- `1`: at least one unsuppressed finding reached the configured threshold.
- `2`: invalid input, incomplete tool execution or scan/runtime error, depending on the command.

## Security and correctness boundaries

- The production ignore matcher is Buildveil's own implementation. It is compared with the pinned Moby `patternmatcher` v0.6.1 reference in the committed differential corpus; Moby is imported by tests only. The corpus covers LF, CRLF and mixed LF/CRLF input (including UTF-8 BOM); lone-CR line endings and cases outside the corpus are not part of the declared compatibility scope. Buildveil retains Dockerfile and selected ignore-file entries as inventory metadata and may prune ignored directory descendants. Its logical inventory is not a byte-for-byte model of the context transferred by a builder.
- Filesystem inventory is a local logical view, not an immutable snapshot or byte-for-byte archive of every Docker/BuildKit transfer. Sparse files, concurrent modifications, symlink semantics, tar metadata, lazy transfer and builder-specific behavior can make actual transfer accounting differ.
- Symlinks are listed but not followed or content-scanned. Their presence makes the scan incomplete. Non-regular entries are skipped and make the scan incomplete.
- Included root `.dockerignore` and Dockerfile-specific ignore metadata files are content-scanned under the configured per-file inspection limit. An effective ignore file also has a 1 MiB parser-input cap; exceeding that cap fails the scan closed rather than silently accepting unparsed rules. Other included ignore metadata that exceeds the per-file inspection limit makes the scan incomplete. Credential detection and source-value redaction remain heuristic and are not a proof that all secrets have been found or removed.
- Files above `--max-file-size` are visible and make the scan incomplete. A clean result must not be interpreted as a complete content scan when `summary.incomplete` is true.
- Built-in Dockerfile source analysis is a bounded implementation, not a complete Dockerfile or BuildKit parser. It recognizes shell-form and JSON-form source/destination lists and these option boundaries: COPY (--from, --chown, --chmod, --exclude, --link, --parents) and ADD (--chown, --chmod, --checksum, --exclude, --link, --keep-git-dir, --unpack). Recognizing an option boundary does not validate the option's complete semantics or execute it. Buildveil resolves only local build-context sources. Sources using COPY --from (build stages, named contexts or images), variable-expanded paths, remote URLs/Git sources, and unknown or ambiguous options are reported as UNCHECKED rather than treated as verified. Heredoc handling and glob matching are limited to the implemented cases and tests. Buildveil does not perform variable expansion, stage or named-context resolution, remote downloads or full BuildKit execution. Use Docker Buildx checks and actual builds to supplement the built-in analysis where available.
- Compose uses the Docker CLI to resolve configuration. Remote Git/HTTP contexts and service-based contexts are not downloaded or scanned. Some Compose build options may not yet have a complete local equivalent.
- Secret detection is finite and heuristic. Encoded, transformed, split or unknown credentials may be missed; harmless high-entropy strings and sensitive-looking filenames may be flagged. No scanner can prove the absence of secrets.
- Image scanning, SBOM generation and some Dockerfile checks depend on optional external programs. Adapter parser tests do not replace running every external tool against real images and versions in your environment.
- AI-generated remediation guidance is optional and requires a configured provider. The AI adapter intentionally excludes paths, file contents and finding messages from its request; only counts, rule IDs, severities and line numbers are sent. The HTML report is a generated, self-contained report. The VS Code extension source is included under `vscode-extension/` and provides context exploration plus unsaved `.dockerignore` impact preview. A compiled VSIX is not included in the source archive; package the extension in your release environment. JavaScript syntax checks pass, but the extension has not yet been runtime-tested inside the VS Code extension host.
- Baselines and ignore-file fixes are local files. CLI ignore-file fixes are written relative to the scanned context root and refuse to proceed when the root or effective ignore-file snapshot has changed. Atomic replacement preserves existing permission bits where supported, but does not preserve custom ACLs, extended attributes or other platform-specific file metadata; replacement files inherit parent-directory defaults. Fixes should still be reviewed; Buildveil does not prove every application build remains semantically correct after a suggested ignore change.
- Buildveil does not transmit project files or matched values. External tools it invokes may independently access registries, networks or vulnerability databases according to their configuration.

Use Buildveil as one layer in a defence-in-depth process. Keep Docker/BuildKit, registry, dependency, runtime and host security controls in place.

## Development and validation

```sh
go test ./...
go test -race ./...
go vet ./...
go build -trimpath ./cmd/buildveil
```

CI runs Go tests, vet and builds on Linux, macOS and Windows; race tests run on Linux. Docker Engine, BuildKit and Compose end-to-end fixtures run on Linux CI. Release archives are produced for Linux, macOS and Windows on amd64 and arm64. The VS Code extension is provided as source in this repository; its extension-host behavior has not yet been qualified as part of this release.

## License

MIT. See [LICENSE](LICENSE).

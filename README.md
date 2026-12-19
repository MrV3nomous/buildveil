<div align="center">
  <img src="docs/assets/buildveil-overview.svg" alt="Buildveil — inspect your Docker build context before the image is built" width="100%" />
  <h1>Buildveil</h1>
  <p><strong>Know what enters your Docker build. Before it becomes an image.</strong></p>
  <p>See which local files Buildveil classifies as included in your Docker build context. Understand your ignore rules. Spot credential-like content and broken supported local COPY/ADD sources before you build.</p>
  <p>
    <a href="https://github.com/MrV3nomous/buildveil/releases/latest">Downloads</a> ·
    <a href="#quick-start">Quick start</a> ·
    <a href="#github-actions">GitHub Actions</a> ·
    <a href="docs/PRODUCT_COMPARISON.md">Product comparison</a>
  </p>
</div>

<p align="center">
  <a href="https://github.com/MrV3nomous/buildveil/releases"><img src="https://img.shields.io/github/v/release/MrV3nomous/buildveil?display_name=tag&color=2563eb" alt="Latest release" /></a>
  <a href="https://github.com/MrV3nomous/buildveil/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/MrV3nomous/buildveil/ci.yml?branch=main&label=CI" alt="CI status" /></a>
  <a href="https://github.com/MrV3nomous/buildveil/actions/workflows/integration.yml"><img src="https://img.shields.io/github/actions/workflow/status/MrV3nomous/buildveil/integration.yml?branch=main&label=Integration" alt="Integration status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26 or newer" />
</p>

> **Current release: v0.2.4 — public testing.** Buildveil is ready for hands-on evaluation, not a claim of complete Docker or container security. Try it on a non-sensitive project and report reproducible issues. Do not upload credentials, private source, or sensitive scan output to public issues.

---

## The build context is part of your attack surface.

A Dockerfile tells the builder what to do. The **build context** tells it what files are available to do it with.

That context can quietly contain `.env` files, private keys, local databases, development dependencies, old build output, or files that were never meant to ship. A `.dockerignore` file helps—but a rule that looks right is not the same as a rule that does what you intended.

**Buildveil makes that boundary visible before the image is built.**

## Quick start

### 1. Install Buildveil

Download the archive for your operating system and CPU from the [latest release](https://github.com/MrV3nomous/buildveil/releases/latest). Verify it with the accompanying `checksums.txt`, extract it, and put the `buildveil` executable somewhere on your `PATH`.

| Platform | Release archive |
|---|---|
| Windows x64 | `buildveil_0.2.4_windows_amd64.zip` |
| Windows ARM64 | `buildveil_0.2.4_windows_arm64.zip` |
| macOS Intel | `buildveil_0.2.4_darwin_amd64.tar.gz` |
| macOS Apple silicon | `buildveil_0.2.4_darwin_arm64.tar.gz` |
| Linux x64 | `buildveil_0.2.4_linux_amd64.tar.gz` |
| Linux ARM64 | `buildveil_0.2.4_linux_arm64.tar.gz` |

**Windows PowerShell — download and verify the x64 release:**

```powershell
$version = "0.2.4"
$asset = "buildveil_${version}_windows_amd64.zip"
$base = "https://github.com/MrV3nomous/buildveil/releases/download/v$version"

Invoke-WebRequest "$base/$asset" -OutFile $asset
Invoke-WebRequest "$base/checksums.txt" -OutFile "checksums.txt"

$line = Get-Content .\checksums.txt | Where-Object { $_ -match ([regex]::Escape($asset) + '$') } | Select-Object -First 1
if (-not $line) { throw "Archive checksum not found." }
$expected = ($line -split '\s+')[0].ToLowerInvariant()
$actual = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA-256 checksum mismatch." }

Expand-Archive -LiteralPath $asset -DestinationPath .\buildveil -Force
$installDir = (Resolve-Path .\buildveil).Path
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ";") -notcontains $installDir) {
    $separator = if ([string]::IsNullOrWhiteSpace($userPath)) { "" } else { ";" }
    [Environment]::SetEnvironmentVariable("Path", "$userPath$separator$installDir", "User")
}
$env:Path = "$installDir;$env:Path"
buildveil version
```

The installation commands add the extracted folder to your user PATH and make Buildveil available in the current PowerShell session.

### 2. Open a Docker project

Change directory to the project that contains your root `Dockerfile`.

### 3. Scan it

```sh
buildveil
```

That's it. A bare `buildveil` scans the current directory. This is equivalent to `buildveil scan .`.

```sh
# Machine-readable report
buildveil --format json

# Scan a different context
buildveil scan ./services/api

# See why a path is included or excluded
buildveil --explain .env
```

**No Buildveil daemon, account or hosted dashboard is required for the core context scan.** Buildveil does not upload your project to a Buildveil service. Docker Compose and Buildx operations use your installed Docker components; optional integrations retain their own runtime, network, registry and authentication requirements.

---

## What Buildveil checks

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>01 · See the context</h3>
      Inventory included and excluded paths, file types, logical sizes, largest files and directories, and the effective ignore decision for a path.
    </td>
    <td width="50%" valign="top">
      <h3>02 · Inspect ignore logic</h3>
      Understand ordered patterns, negation, common globs, Dockerfile-specific ignore files, unused rules, and rules that never determine the final decision.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>03 · Find risky inputs</h3>
      Detect selected sensitive filenames and credential-like content in included files. Findings redact matched values and file contents.
    </td>
    <td width="50%" valign="top">
      <h3>04 · Check Dockerfile sources</h3>
      Validate supported local <code>COPY</code>/<code>ADD</code> sources against the context. Distinguish valid, excluded, missing, and unresolved sources.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>05 · Review changes safely</h3>
      Compare a proposed <code>.dockerignore</code>, preview suggested additions, or explicitly apply safe suggestions and re-scan.
    </td>
    <td width="50%" valign="top">
      <h3>06 · Put it in the workflow</h3>
      Enforce severity thresholds, policies, baselines and suppressions. Export text, JSON, SARIF, Markdown, HTML or GitHub workflow annotations.
    </td>
  </tr>
</table>

### More than a one-file scanner

- **Compose builds:** discover local service build contexts, overlays, inline Dockerfiles and local additional contexts through `docker compose config`.
- **Packaging drift:** compare Git-ignored paths with Docker-included paths, spot sensitive-looking tracked files, and inspect npm package contents when Git and npm are available.
- **Dockerfile checks:** run selected built-in checks, with optional Hadolint and Docker Buildx checks.
- **Image and SBOM workflows:** invoke installed Trivy, Dockle, Docker Scout, dive and Syft tools through supported adapters.
- **AI explanations:** request advisory guidance using local Ollama or OpenAI, Anthropic and Google Gemini providers. Cloud providers receive only redacted finding metadata—not source files, paths or matched values.
- **Developer surfaces:** Go scan API, JavaScript SDK and a VS Code extension. The VS Code extension is still experimental; its extension-host runtime is not yet release-certified.

## Run it in CI with GitHub Actions

Add this workflow to `.github/workflows/buildveil.yml`:

```yaml
name: Docker build-input security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  buildveil:
    runs-on: ubuntu-latest
    steps:
      - name: Check out source
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7

      - name: Inspect Docker build inputs
        uses: MrV3nomous/buildveil@v0.2.4
        with:
          context: .
          fail-on: high
          format: github
```

The action installs the requested Go version, runs Buildveil, and writes GitHub workflow annotations. Set `fail-on` to `none`, `info`, `low`, `medium`, `high` or `critical` to choose the gate. You can provide a JSON policy with the `config` input.

For reusable reports, set `format: sarif` and `report-path: buildveil-report`, then upload `buildveil-report.sarif` using GitHub's code-scanning upload action. That workflow needs the `security-events: write` permission.

> The GitHub Action is usable directly from this repository today. GitHub Marketplace publication is a separate release step; it is not yet listed as a Marketplace action.

---

## A focused tool, not another everything-scanner

Buildveil is strongest **before there is an image to scan**. It connects the Docker ignore decision, the local files available to the builder, selected secret signals, and Dockerfile source references in one build-context report.

| Tool | Its centre of gravity | Where Buildveil adds value |
|---|---|---|
| **Buildveil** | Local Docker build-context inventory and pre-build input checks | The context boundary is the product: explain ignore decisions, inspect included paths, check supported local `COPY`/`ADD` sources, compare proposed ignore rules. |
| [Trivy](https://trivy.dev/) | Vulnerability, secret, misconfiguration and licence scanning across images, filesystems and other targets | Buildveil adds Docker-context-aware inventory and ignore explanations; it can also stage included context files for an optional Trivy filesystem scan. |
| [Docker Scout](https://docs.docker.com/scout/) | Image component inventory, SBOM-backed vulnerability analysis and remediation guidance | Buildveil runs earlier, before an image is built; Scout goes deeper on image composition and vulnerability lifecycle. |
| [Hadolint](https://github.com/hadolint/hadolint) | Dockerfile syntax, best-practice and shell linting | Buildveil checks the files available to the build and supported local `COPY`/`ADD` sources; it can invoke Hadolint for deeper lint rules. |
| [Docker Buildx checks](https://docs.docker.com/build/checks/) | BuildKit's native Dockerfile and build-configuration checks | Buildveil adds context inventory, ignore-rule reasoning and local source checks; Buildx supplies the builder's own checks. |
| [Dockle](https://github.com/goodwithtech/dockle) | Container-image hygiene and CIS-oriented image checks | Buildveil examines inputs before an image exists; Dockle evaluates the resulting image. |
| [dive](https://github.com/wagoodman/dive) | Image layers, changed files and estimated wasted space | Buildveil helps inspect what may enter the build; dive helps inspect what ended up in the image layers. |
| [Syft](https://github.com/anchore/syft) | Software bill of materials for images, filesystems and archives | Buildveil focuses on context exposure and build-input mistakes; Syft produces package inventories and SBOMs. Buildveil can invoke Syft for SBOM generation. |

**The point is not to replace these tools.** Use Buildveil to review the inputs, then use the specialist scanners that answer the next questions. The detailed scope matrix and integration boundaries are in [the product comparison](docs/PRODUCT_COMPARISON.md).

---

## Useful commands

| Goal | Command |
|---|---|
| Scan this project | `buildveil` |
| Get scan options | `buildveil --help` |
| Get all commands | `buildveil help` |
| Scan another context | `buildveil scan ./path/to/context` |
| Export JSON or SARIF | `buildveil --format json` · `buildveil --format sarif` |
| List every observed path | `buildveil scan . --list all` |
| Explain an ignore decision | `buildveil --explain .env` |
| Compare an ignore proposal | `buildveil ignore compare . --ignore-file ../proposed.dockerignore` |
| Audit Compose services | `buildveil compose . --file compose.yaml` |
| Compare Git and Docker boundaries | `buildveil drift .` |
| Lint Dockerfile | `buildveil dockerfile lint .` |
| Inspect integrations | `buildveil tools` |
| Scan an image with installed tools | `buildveil image scan my-app:latest --tool trivy --tool dockle` |
| Generate an SBOM with installed tools | `buildveil sbom my-app:latest --tool syft --format cyclonedx-json` |

Run `buildveil --help` for all scan flags. The [detailed guide](DETAILED_GUIDE.md) retains the full command reference, policy example, report formats, AI provider setup and technical caveats.

## Integrations are optional

Buildveil's core scanner is a Go program. The following tools are **not bundled**; install them separately when you need their capabilities.

| Tool | Buildveil workflow |
|---|---|
| Trivy | Image scanning; filesystem scan of staged included context files |
| Docker Scout | Image CVE and supported SBOM workflows |
| Dockle | Image hygiene checks |
| dive | Image-layer efficiency gate |
| Hadolint | Dockerfile and `RUN` shell linting |
| Docker Buildx | Native build checks |
| Syft | CycloneDX and SPDX SBOM generation |
| DockSec, DockerDNA, Docker Doctor | Controlled CLI pass-through; upstream tools remain responsible for their own features and output |

Run `buildveil tools` to see which supported executables are available on your machine. Each integration keeps its own licensing, network, registry authentication and database requirements.

## Reports and exit codes

Buildveil can emit **text, JSON, SARIF 2.1.0, Markdown, HTML and GitHub workflow annotations**, depending on the command. JSON policy files can define context budgets, failure thresholds and selected Dockerfile checks. Baselines and rule suppressions help keep repeat scans actionable.

| Exit code | Meaning |
|---|---|
| `0` | Scan completed and no finding reached the configured failure threshold. |
| `1` | At least one unsuppressed finding reached the configured failure threshold. |
| `2` | Invalid input, incomplete tool execution or a scan/runtime error, depending on the command. |

## Designed to be transparent about its limits

Buildveil is a security aid, not a proof that a build or image is safe.

- Secret detection is heuristic and finite. Unknown, transformed, split or encoded credentials can be missed; benign high-entropy values can be flagged.
- The Docker ignore matcher is differentially tested against a pinned Moby `patternmatcher` v0.6.1 corpus. This is bounded evidence, not certification against every Docker, Moby or BuildKit case.
- `COPY`/`ADD` analysis is a bounded implementation. Build stages, named contexts, variables, remote sources and ambiguous cases may be reported as unchecked rather than verified.
- The inventory is a local logical view, not an immutable snapshot or byte-for-byte reproduction of the builder's transfer. Symlinks and unsupported entries are not followed; oversized or unreadable files can make a scan incomplete.
- Compose remote Git/HTTP and service-based contexts are reported but are not downloaded or fully reconstructed.
- Optional integrations are separate programs. Buildveil does not bundle them or reimplement their full scanners.
- A clean result with `summary.incomplete: true` is not a complete content scan. Review the report's completeness status.

For the full filesystem race model, parser limits, supported ignore behavior and redaction boundaries, read [SECURITY.md](SECURITY.md) and the [detailed guide](DETAILED_GUIDE.md).

## Project status and documentation

Buildveil **v0.2.4 is a public testing release**. The v1.0.0 release gates are tracked separately and must be completed before calling the project 1.0-ready.

- [Detailed CLI and installation guide](DETAILED_GUIDE.md)
- [Product comparison and integration boundaries](docs/PRODUCT_COMPARISON.md)
- [Competitive parity register](docs/COMPETITIVE_PARITY.md)
- [v1.0 completion checklist](docs/V1_RELEASE_CHECKLIST.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [MIT License](LICENSE)

<p align="center"><strong>Know what goes in. Build with your eyes open.</strong></p>

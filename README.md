<div align="center">
  <img src="docs/assets/buildveil-overview.svg" alt="Buildveil — inspect your Docker build context before the image is built" width="100%" />
  <h1>Buildveil</h1>
  <p><strong>Know what enters your Docker build. Before it becomes an image.</strong></p>
  <p>Inspect the files available to your Docker build. Understand your ignore rules, identify credential-like content, and check supported local Dockerfile COPY/ADD sources before you build.</p>
  <p>
    <a href="https://github.com/MrV3nomous/buildveil/releases/latest">Downloads</a> ·
    <a href="#quick-start">Quick start</a> ·
    <a href="#github-actions">GitHub Actions</a> ·
    <a href="docs/PRODUCT_COMPARISON.md">Product comparison</a> ·
    <a href="vscode-extension/README.md">VS Code extension</a> ·
    <a href="docs/PUBLISHING.md">Developer package publishing</a>
  </p>
</div>

<p align="center">
  <a href="https://github.com/MrV3nomous/buildveil/releases"><img src="https://img.shields.io/github/v/release/MrV3nomous/buildveil?display_name=tag&color=2563eb" alt="Latest release" /></a>
  <a href="https://github.com/MrV3nomous/buildveil/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/MrV3nomous/buildveil/ci.yml?branch=main&label=CI" alt="CI status" /></a>
  <a href="https://github.com/MrV3nomous/buildveil/actions/workflows/integration.yml"><img src="https://img.shields.io/github/actions/workflow/status/MrV3nomous/buildveil/integration.yml?branch=main&label=Integration" alt="Integration status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a.svg" alt="MIT license" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26 or newer" />
</p>

---

## The build context is part of your attack surface.

A Dockerfile tells the builder what to do. The **build context** tells it what files are available to do it with.

That context can quietly contain `.env` files, private keys, local databases, development dependencies, old build output, or files that were never meant to ship. A `.dockerignore` file helps—but a rule that looks right is not necessarily a rule that does what you intended.

**Buildveil makes that boundary visible before the image is built.**

## GitHub Actions

Catch risky Docker build inputs before your CI pipeline builds an image.

Buildveil integrates directly into GitHub Actions. It installs the CLI, scans your selected Docker build context, and reports findings as GitHub Actions workflow annotations.

### Quick start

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
        uses: MrV3nomous/buildveil@v0.2.5
        with:
          context: .
          fail-on: high
          format: github
```

That's it. Buildveil scans the selected context and writes findings as GitHub Actions workflow annotations. The action automatically selects the Buildveil CLI version corresponding to its release tag.

### Action inputs

| Input | Default | Description |
|---|---|---|
| `version` | Automatic | Buildveil release tag or full commit SHA. Defaults to the Action's release ref, or `v0.2.5` for branch refs. |
| `context` | `.` | Relative path to the Docker build context. |
| `fail-on` | `high` | Minimum finding severity that causes the scan to fail. |
| `format` | `github` | Output format: `github`, `text`, `json`, `sarif`, `markdown` or `html`. |
| `config` | Empty | Optional relative path to a Buildveil JSON policy file. |
| `report-path` | `buildveil-report` | Base destination path for non-GitHub report formats. The appropriate file extension is appended automatically. |
| `go-version` | `1.27.x` | Go version used to install and run Buildveil. |

### Choose your security threshold

Use `fail-on` to control how strict the CI gate should be:

| Value | Behaviour |
|---|---|
| `none` | Never fail based on finding severity. |
| `info` | Fail on informational findings and above. |
| `low` | Fail on low and higher findings. |
| `medium` | Fail on medium and higher findings. |
| `high` | Fail on high and critical findings. |
| `critical` | Fail only on critical findings. |

### Action outputs

| Output | Description |
|---|---|
| `buildveil_version` | Buildveil CLI release tag or commit SHA selected for the scan. |
| `report-path` | Path to the generated report. Empty when using GitHub workflow annotations. |

### Permissions

The basic scan only needs:

```yaml
permissions:
  contents: read
```

For SARIF uploads to GitHub Code Scanning, also grant:

```yaml
permissions:
  contents: read
  security-events: write
```

### Export a SARIF report

Buildveil can generate SARIF 2.1.0 reports for GitHub Code Scanning.

```yaml
name: Docker build-input security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  buildveil:
    runs-on: ubuntu-latest
    steps:
      - name: Check out source
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7

      - name: Inspect Docker build inputs
        uses: MrV3nomous/buildveil@v0.2.5
        with:
          context: .
          fail-on: high
          format: sarif
          report-path: buildveil-report

      - name: Upload Buildveil SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: buildveil-report.sarif
```

Buildveil appends the appropriate extension to `report-path`. For example, `buildveil-report` becomes `buildveil-report.sarif` when using SARIF format.

### What the Action checks

- **Build context:** Files and directories available to the Docker build.
- **Ignore rules:** Effective `.dockerignore` decisions, patterns and exclusions.
- **Credential exposure:** Selected sensitive filenames and credential-like content.
- **Dockerfile sources:** Supported local `COPY` and `ADD` sources checked against the build context.
- **Policy enforcement:** Severity thresholds and JSON policy configuration.
- **Reports:** GitHub annotations, JSON, SARIF, Markdown, HTML and text.

Buildveil complements image scanners and Dockerfile linters. It focuses on the files available to the build before the image exists.

---

## Quick start

### 1. Install Buildveil

Download the archive for your operating system and CPU architecture from the [latest release](https://github.com/MrV3nomous/buildveil/releases/latest). Verify it with the accompanying `checksums.txt`, extract it, and put the `buildveil` executable somewhere on your `PATH`.

| Platform | Release archive |
|---|---|
| Windows x64 | `buildveil_0.2.5_windows_amd64.zip` |
| Windows ARM64 | `buildveil_0.2.5_windows_arm64.zip` |
| macOS Intel | `buildveil_0.2.5_darwin_amd64.tar.gz` |
| macOS Apple silicon | `buildveil_0.2.5_darwin_arm64.tar.gz` |
| Linux x64 | `buildveil_0.2.5_linux_amd64.tar.gz` |
| Linux ARM64 | `buildveil_0.2.5_linux_arm64.tar.gz` |

**Windows PowerShell — download and verify the x64 release:**

```powershell
$version = "0.2.5"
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

A bare `buildveil` scans the current directory. This is equivalent to `buildveil scan .`.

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

### Beyond the build context

- **Compose builds:** discover local service build contexts, overlays, inline Dockerfiles and local additional contexts through `docker compose config`.
- **Packaging drift:** compare Git-ignored paths with Docker-included paths, spot sensitive-looking tracked files, and inspect npm package contents when Git and npm are available.
- **Dockerfile checks:** run selected built-in checks, with optional Hadolint and Docker Buildx checks.
- **Image and SBOM workflows:** invoke installed Trivy, Dockle, Docker Scout, dive and Syft tools through supported adapters.
- **AI explanations:** request advisory guidance using local Ollama or OpenAI, Anthropic and Google Gemini providers. Cloud providers receive only redacted finding metadata—not source files, paths or matched values.
- **Developer APIs:** Go scan API and JavaScript/TypeScript SDK.
- **VS Code extension:** scan a context, explore its inventory and preview unsaved ignore-file changes. Requires the Buildveil CLI installed separately and supports VS Code 1.85 or newer. See the [extension guide](vscode-extension/README.md) for packaging and installation.

---

## Built for the build-input layer

Buildveil gives developers visibility into the files made available to Docker before an image exists. It connects ignore decisions, local context inventory, selected credential signals, and supported Dockerfile source references in one build-context workflow.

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

Buildveil complements specialist tools throughout the container-security workflow. Review build inputs with Buildveil, then use the tools dedicated to image vulnerabilities, Dockerfile linting, image hygiene, layer analysis and SBOM generation.

See the [product comparison](docs/PRODUCT_COMPARISON.md) for the capability and integration details.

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

Run `buildveil scan --help` for scan flags and `buildveil --help` for general usage. The [detailed guide](DETAILED_GUIDE.md) retains the full command reference, policy example, report formats, AI provider setup and technical details.

## Integrations

Buildveil's core scanner is a Go program. The following tools are optional and are installed separately when their capabilities are needed.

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

## Security model

Buildveil focuses on Docker build inputs and works alongside Docker BuildKit and specialist image-security tools.
It provides security signals, not a guarantee that a build or image is safe.

For implementation details, supported behavior, scan completeness, data handling and security boundaries, see [SECURITY.md](SECURITY.md) and the [detailed guide](DETAILED_GUIDE.md).

## Documentation

- [Detailed CLI and installation guide](DETAILED_GUIDE.md)
- [Product comparison and integration boundaries](docs/PRODUCT_COMPARISON.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [MIT License](LICENSE)

<p align="center"><strong>Know what goes in. Build with control.</strong></p>

# Buildveil

**Know what enters your Docker build. Stop what shouldn't.**

Buildveil is a local pre-build security scanner for Docker build-context directories. It inspects files selected by its supported `.dockerignore` rules, scans the selected Dockerfile separately, and reports suspicious credential content and sensitive filenames without printing matched values.

```sh
go run ./cmd/buildveil scan .
go run ./cmd/buildveil scan . --strict
go run ./cmd/buildveil scan . --format json
go run ./cmd/buildveil scan . --format sarif
```

## Capabilities in this release

- Local scanning with no network requests and no source-file uploads.
- Ordered ignore and negation rules with a documented practical subset of Docker ignore syntax.
- Dockerfile-specific ignore-file selection using `<Dockerfile>.dockerignore` when present, taking precedence over the root `.dockerignore`.
- Separate inspection of the selected Dockerfile, even though Dockerfile and ignore files are metadata inputs to the builder.
- Regular-file inspection with a configurable per-file size limit.
- No symbolic-link traversal; a selected Dockerfile that is a symlink or traverses a symlinked parent is rejected.
- Credential detection for selected AWS, GitHub, Slack, Google, Stripe, SendGrid, npm and PyPI token formats, private-key headers, and generic credential assignments.
- Sensitive filename indicators for environment files, private-key names and extensions, credentials and secrets.
- Shannon-entropy heuristics for long candidate strings, reported without exposing candidate values.
- Text, JSON and SARIF 2.1.0 output.
- Strict mode for CI gating.
- Redacted findings containing only paths, line numbers, rule identifiers and severities.
- Cross-platform CI for Linux, macOS and Windows.
- GoReleaser configuration for Linux, macOS and Windows on amd64 and arm64.
- Reproducible benchmark harness and an initial performance baseline.

## Install

Requires Go 1.23 or newer.

```sh
git clone https://github.com/MrV3nomous/buildveil.git
cd buildveil
go test ./...
go build -trimpath -o buildveil ./cmd/buildveil
```

## Usage

```sh
buildveil scan [context-directory] [flags]
buildveil version
```

| Flag | Default | Description |
|---|---|---|
| `--file` | `Dockerfile` | Dockerfile path relative to the context directory |
| `--max-file-size` | `4194304` | Maximum bytes read from an individual file |
| `--format` | `text` | Output format: `text`, `json` or `sarif` |
| `--json` | `false` | Compatibility shortcut for `--format json` |
| `--strict` | `false` | Exit with status 1 when findings exist |

Examples:

```sh
buildveil scan ./service --file docker/Production.Dockerfile --strict
buildveil scan . --format sarif > buildveil.sarif
buildveil scan . --format json > buildveil.json
```

## Exit codes

- `0`: scan completed and the selected mode permits the result.
- `1`: findings were detected and strict mode is enabled.
- `2`: invalid command, invalid options or scan error.

## Docker compatibility boundary

Buildveil is not yet a Docker-engine-equivalent context packer. Its ignore matcher intentionally implements a practical subset and has not been validated against the complete Moby `patternmatcher` conformance suite. Complex wildcard edge cases, platform-specific path behavior and full Docker build-context packaging semantics are not guaranteed. Dockerfile `COPY` and `ADD` source resolution, Compose build contexts, context size budgets, baselines, policy files and automated remediation are not included in this release.

Buildveil does not invoke Docker, inspect image layers, read remote build contexts, or claim that a clean scan proves a build is safe. Secret-pattern coverage is finite; unknown formats and encoded or transformed values can be missed. Filename findings are heuristics and may need review. Use it as an additional pre-build control, not as the sole security control for a production pipeline.

## Privacy and security

All scanning happens locally. Buildveil does not transmit source files, matched values or scan results. Findings never include the matched text. The scanner skips symbolic links and fails on filesystem traversal errors rather than silently reporting a complete scan. Files larger than the configured limit are skipped and counted.

A local filesystem can change while a scan is running. Buildveil does not provide an immutable filesystem snapshot. Run it against the same checkout and build context that will be passed to Docker, and avoid concurrent modifications during scanning.

## Development

```sh
go test ./...
go test -race ./...
go vet ./...
go build -trimpath ./cmd/buildveil
```

The CI workflow runs tests, vet and builds on Linux, macOS and Windows. Release artifacts are produced when a `v*` tag is pushed.

## License

MIT. See [LICENSE](LICENSE).

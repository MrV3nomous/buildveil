# Contributing

Thanks for helping test and improve Buildveil.

Contributions should preserve Buildveil's core guarantees: local processing, redacted output, explicit scan limitations and no silent success after incomplete traversal.

## Before opening a pull request

Run the checks relevant to the files you changed:

```sh
gofmt -w ./cmd ./internal
go test ./...
go test -race ./...
go vet ./...
go build -trimpath ./cmd/buildveil
node --check sdk/javascript/index.mjs
npm test --prefix sdk/javascript
npm run check --prefix vscode-extension
npm test --prefix vscode-extension
npm ci --prefix vscode-extension/test
npm test --prefix vscode-extension/test
```

The CI workflows run the Go checks on Linux, macOS and Windows, run race tests on Linux, and exercise Docker BuildKit and Compose integration on Linux.

Add regression tests for behavior changes. Do not add real credentials to fixtures, screenshots, issue reports or test output. Use synthetic values and sanitize paths or logs that may expose private project details.

Changes to Docker ignore behavior should include cases derived from the upstream Moby patternmatcher test suite and must not be described as fully Docker-compatible until the relevant conformance suite passes.

Please keep pull requests focused. Describe the user-visible impact, the relevant design trade-offs, the tests you ran, and any technical constraints or edge cases. For security vulnerabilities, do not open a public issue; follow the private reporting guidance in [SECURITY.md](SECURITY.md).

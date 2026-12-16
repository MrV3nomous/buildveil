# Contributing

Contributions should preserve Buildveil's core guarantees: local processing, redacted output, explicit scan limitations and no silent success after incomplete traversal.

Before opening a pull request, run:

```sh
gofmt -w ./cmd ./internal
go test ./...
go test -race ./...
go vet ./...
go build -trimpath ./cmd/buildveil
```

Add regression tests for behavior changes. Do not add real credentials to fixtures. Changes to Docker ignore behavior should include cases derived from the upstream Moby patternmatcher test suite and must not be described as fully Docker-compatible until the relevant conformance suite passes.

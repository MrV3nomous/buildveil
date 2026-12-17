---
name: buildveil
description: Audit Docker build contexts, Dockerfiles, Compose builds, ignore rules and container images with the Buildveil CLI. Use when reviewing Docker build inputs, secret exposure, context size, .dockerignore behavior, container image security or SBOMs.
---

# Buildveil workflow

Use the Buildveil executable rather than reimplementing Docker ignore semantics in agent reasoning.

## Scan a local build context

Run `buildveil scan CONTEXT --format json --fail-on none`. Read the structured result and check:

- `summary.incomplete` before describing the scan as complete.
- `files` for included/excluded paths and the matched ignore-rule decisions.
- `findings` for redacted security and hygiene diagnostics.
- `copy_checks` for local Dockerfile `COPY` and `ADD` source problems.
- `dockerfile_diagnostics` for built-in Dockerfile recommendations.

Never ask Buildveil to print or reproduce matched secret values. Its findings are intended to contain metadata only.

## Explain and compare ignore rules

Run `buildveil scan CONTEXT --explain PATH` to inspect why a path is included or excluded.

Run `buildveil ignore compare CONTEXT --ignore-file PROPOSED_FILE --format json` before recommending an ignore-file change. Review newly included paths, newly excluded paths, new findings and newly broken `COPY`/`ADD` sources.

## Compose projects

Run `buildveil compose PROJECT --file compose.yaml --format json`. Repeated `--file` flags preserve Compose overlay order. Check warnings for remote or unscanned contexts.

## Cross-boundary drift

Run `buildveil drift CONTEXT --format json` when Git and npm packaging boundaries are relevant. Note warnings when Git or npm tooling is unavailable.

## Image checks and SBOMs

Run `buildveil tools --format json` before invoking optional integrations. Use `buildveil image scan IMAGE --tool trivy --tool dockle --tool docker-scout --tool dive` only for tools that are installed. Use `buildveil sbom IMAGE --tool syft --format cyclonedx-json` for a CycloneDX SBOM when Syft is installed.

## Reporting requirements

State which external integrations actually ran. Never imply that a skipped remote context, uninstalled scanner, oversized file or incomplete scan was inspected. Treat a clean result as evidence only for the checks that ran and the files that were inspected.

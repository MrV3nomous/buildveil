# Buildveil product comparison

This page compares **inspection targets and product roles**, not overall quality scores. These projects solve overlapping but different problems. Buildveil is intended to complement specialist tools, not claim to replace them.

## The point in the lifecycle

| Stage | Question | Tool category |
|---|---|---|
| Before the build | Which files are available to the builder? What does `.dockerignore` actually exclude? Do supported local `COPY`/`ADD` sources exist? | **Buildveil's primary focus** |
| Dockerfile validation | Does the Dockerfile or build configuration violate known build rules? | Docker Buildx checks, Hadolint; selected checks in Buildveil |
| After the image exists | Which packages and vulnerabilities are inside the image? What image hygiene or layer-efficiency issues exist? | Trivy, Docker Scout, Dockle, dive |
| Component inventory | Which software packages should appear in an SBOM? | Syft, Trivy, Docker Scout |

## Capability comparison

| Product | Primary target | Strong at | Buildveil's relationship to it |
|---|---|---|---|
| **Buildveil** | Local Docker build context and related build inputs | Included/excluded inventory; per-path ignore explanations; selected path/content secret heuristics; supported local `COPY`/`ADD` source checks; ignore-file impact comparison; Compose context discovery; Git/npm packaging drift; local policies, baselines and CI reports; a VS Code companion with scan, explorer and unsaved ignore-preview commands | These are the capabilities Buildveil implements directly, subject to the documented limits below. |
| [Trivy](https://trivy.dev/) | Container images, filesystems, repositories, configuration and other targets | Vulnerability scanning, secret scanning, misconfiguration checks, licence and package analysis | Complementary. Buildveil adds a Docker-context-aware view and can invoke Trivy on staged included regular files or on an image. Trivy remains the specialist scanner and owns its rules, database and coverage. |
| [Docker Scout](https://docs.docker.com/scout/) | Images and their software-component metadata | SBOM-backed vulnerability analysis, policy evaluation, image comparison and base-image remediation recommendations | Complementary. Buildveil audits source inputs before build; Scout analyses image composition and vulnerability posture after the artifact exists. |
| [Hadolint](https://github.com/hadolint/hadolint) | Dockerfiles and shell snippets in `RUN` | Dockerfile AST-based best-practice rules and ShellCheck-backed shell linting | Complementary. Buildveil checks context files and supported local source references. Its optional Hadolint adapter delegates deeper linting to Hadolint. |
| [Docker Buildx / BuildKit checks](https://docs.docker.com/build/checks/) | Dockerfile and build configuration | Builder-native checks before executing build steps | Complementary. Buildveil adds inventory and ignore-rule reasoning; its optional Buildx adapter asks the builder to run its own checks. |
| [Dockle](https://github.com/goodwithtech/dockle) | Container images | Image configuration and hygiene checks, including CIS-oriented checkpoints | Complementary. Buildveil examines local build inputs; Dockle evaluates the image result. |
| [dive](https://github.com/wagoodman/dive) | Container image layers | Layer-by-layer file inspection and estimated wasted space | Complementary. Buildveil operates before image layers exist; dive helps explain the image that was produced. |
| [Syft](https://github.com/anchore/syft) | Images, filesystems and archives | Package discovery and SBOM generation in formats including CycloneDX and SPDX | Complementary. Buildveil checks build-context exposure; its optional Syft integration generates the SBOM. |

## What Buildveil contributes directly

### 1. A Docker-aware view of the context

A generic filesystem listing does not by itself explain a Docker context's effective include/exclude decisions. Buildveil inventories observed paths using its own Docker-ignore matcher, reports the matching rules, and accounts for included and excluded entries. The matcher is differentially tested against a pinned Moby `patternmatcher` v0.6.1 corpus; this is a bounded test corpus, not complete Docker/BuildKit conformance certification.

### 2. Connect the context to Dockerfile sources

Buildveil checks supported local `COPY` and `ADD` source references against the inventoried context. It distinguishes valid, excluded, missing and unchecked sources. Build-stage references, named contexts, variable-expanded paths, remote sources and ambiguous syntax are not fully resolved; those cases must not be treated as verified.

### 3. Review `.dockerignore` changes before adopting them

The ignore comparison workflow shows how a proposed ignore file changes the observed path set, selected findings and supported `COPY`/`ADD` checks. Safe suggestions can be previewed; applying them is explicit and triggers a re-scan. The suggestions are heuristics and must be reviewed.

### 4. Carry the same report into CI

Local scans and the composite GitHub Action can enforce severity thresholds and policies and emit reports or workflow annotations. The action is available directly from this repository; Marketplace listing is a separate publication step.

## Native implementation vs external integration

| Capability | Buildveil status | Notes |
|---|---|---|
| Context inventory and ignore explanations | Built in | Logical filesystem inventory; not a byte-identical builder transfer snapshot. |
| Secret-like path and content detection | Built in | Finite heuristic patterns; redacts matched values in findings. Not a guarantee that all secrets are found. |
| `COPY`/`ADD` local-source checks | Built in, bounded | Not a full Dockerfile or BuildKit parser. Unresolved cases are reported as unchecked. |
| Proposed ignore comparison and suggestions | Built in | Suggestions require review; applying fixes is explicit. |
| Compose service context discovery | Built in around Docker Compose resolution | Calls the installed `docker compose config`; remote and service-based contexts are not downloaded. |
| Git/npm packaging drift | Built in around local executables | Requires Git and/or npm; not a complete analysis of every workspace/package edge case. |
| Dockerfile best-practice checks | Selected built-in rules | Not the full Hadolint or BuildKit rule catalogue. |
| Buildx checks | External adapter | Requires separately installed Docker Buildx. |
| Trivy, Dockle, Docker Scout, dive, Hadolint, Syft | External adapters | Each executable, its database, registry access, authentication and licence remain external. |
| DockSec, DockerDNA, Docker Doctor | Controlled CLI pass-through | Arguments and exit status are forwarded to separately installed upstream tools; this is not native implementation or normalized reporting. |
| AI explanations | Built-in orchestration; provider is external | Sends aggregate counts and finding rule/severity/line metadata. Cloud providers receive that redacted metadata; local Ollama avoids sending the request to a cloud provider. |
| VS Code extension | Built-in companion interface | Packages as a VSIX and invokes the separately installed local CLI; it does not bundle a separate scanner. |


## Why use Buildveil alongside the specialists?

- **Earlier feedback:** inspect the files available to a build before spending time building an image.
- **A useful explanation:** see why a path is included or excluded, not only a list of scanner findings.
- **Build-input context:** connect selected secret-like signals with Dockerfile source references and proposed ignore changes.
- **One local workflow:** produce a readable report for a developer or a thresholded result for CI.
- **No false promise of replacement:** keep Trivy, Scout, Hadolint, BuildKit, Dockle, dive and Syft for the jobs they specialise in.

## Official references

- [Trivy documentation](https://trivy.dev/docs/latest/)
- [Docker Scout documentation](https://docs.docker.com/scout/)
- [Hadolint repository and rule documentation](https://github.com/hadolint/hadolint)
- [Docker Build checks](https://docs.docker.com/build/checks/)
- [Dockle repository and checkpoints](https://github.com/goodwithtech/dockle)
- [dive repository](https://github.com/wagoodman/dive)
- [Syft repository and SBOM documentation](https://github.com/anchore/syft)

*Comparison reflects the capabilities and integrations available in Buildveil v0.2.4. Refer to the linked official documentation for the latest details about upstream tools.*

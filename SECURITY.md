# Security policy

Please do not publish an unpatched vulnerability in a public issue. Use GitHub's private vulnerability reporting for this repository when it is enabled.

Buildveil is a pre-build scanner and is not a substitute for secret management, code review, image scanning or Docker build isolation. Its detection rules are finite and can produce false positives or miss unsupported credential formats.

Do not include real credentials in bug reports, fixtures, screenshots or test output. Use synthetic values. When reporting a finding, include the rule identifier, operating system, Buildveil version and a minimal sanitized reproduction.

AI-assisted remediation is opt-in. Buildveil sends only aggregate scan counts, finding rule identifiers, severities and line numbers to the selected AI provider. It deliberately excludes source contents, matched credential values, file paths and finding messages. Cloud provider requests still leave the machine; use a local Ollama endpoint when reports must remain local. AI output is untrusted advisory text and is never executed or applied automatically.

Optional third-party scanners such as Trivy, Dockle, Docker Scout, dive, Hadolint, Buildx and SBOM generators retain their own network, registry, authentication and data-handling behavior. Review those tools' configuration before enabling them in sensitive environments.

Buildveil rejects a symlink selected as the build-context root and does not follow symlinks encountered inside the context. Parent-path aliases are canonicalized before file operations. The scanner uses bounded inventory and file-read limits, but it does not provide an immutable filesystem snapshot; avoid concurrent modifications while scanning.

## Filesystem boundary and race model

Buildveil opens build contexts and output directories using Go's handle-scoped `os.Root` API. Context traversal, inventory-relative reads, and atomic baseline/report replacement are performed relative to opened directory handles. Regular files are checked against the metadata snapshot captured during inventory and checked again after reading; if an entry or parent directory changes, the operation fails rather than silently scanning a different pathname target.

This is traversal-resistant, not a universal filesystem snapshot. Go's `os.Root` prevents path traversal and symlink escapes, but it does not prevent traversal across mount points or bind mounts. In-place writes by another process can also race with a read; Buildveil compares file identity, size, and modification time before and after reading and fails when a change is observed, but filesystems and adversaries able to manipulate timestamps can limit that signal. External programs such as Docker Buildx, Git and npm are separate processes and receive ordinary pathnames; Buildveil cannot bind their internal file reads to its open Root handles. Trivy filesystem scanning uses a bounded staging copy created from rooted reads. For high-assurance scans, scan an immutable checkout or snapshot and prevent concurrent writers to the build context.

The minimum supported Go version is 1.25 because Buildveil uses `os.Root` and its root-relative `Rename` operation for filesystem confinement and atomic replacement.

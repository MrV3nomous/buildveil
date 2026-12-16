# Security policy

Please do not publish an unpatched vulnerability in a public issue. Use GitHub's private vulnerability reporting for this repository when it is enabled.

Buildveil is a pre-build scanner and is not a substitute for secret management, code review, image scanning or Docker build isolation. Its detection rules are finite and can produce false positives or miss unsupported credential formats.

Do not include real credentials in bug reports, fixtures, screenshots or test output. Use synthetic values. When reporting a finding, include the rule identifier, operating system, Buildveil version and a minimal sanitized reproduction.

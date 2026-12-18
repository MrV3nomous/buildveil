package secret

import (
	"math"
	"net/url"
	"regexp"
	"strings"
)

type Match struct {
	Rule     string
	Severity string
}

type pattern struct {
	name     string
	severity string
	expr     *regexp.Regexp
}

var entropyCandidate = regexp.MustCompile(`[A-Za-z0-9_+/=-]{24,}`)
var genericCredentialAssignment = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])["']?([A-Za-z0-9_.-]+)["']?\s*[:=]\s*["']?([^\s"',}&;]{8,})`)

func hasGenericCredentialAssignment(line string) bool {
	for _, assignment := range genericCredentialAssignment.FindAllStringSubmatch(line, -1) {
		key := camelCaseBoundary.ReplaceAllString(assignment[1], `${1}_${2}`)
		words := strings.FieldsFunc(strings.ToLower(key), func(character rune) bool {
			return !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9'))
		})
		for _, word := range words {
			switch word {
			case "token", "secret", "password", "passwd", "passphrase", "passcode", "pwd", "key", "credential", "auth", "apikey", "accesskey", "privatekey", "secretkey":
				return true
			}
		}
	}
	return false
}

var bearerCredential = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`)
var patterns = []pattern{
	{name: "aws-access-key", severity: "high", expr: regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "github-token", severity: "high", expr: regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
	{name: "gitlab-token", severity: "high", expr: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
	{name: "slack-token", severity: "high", expr: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{name: "discord-token", severity: "high", expr: regexp.MustCompile(`(?i)\bM[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{20,}\b`)},
	{name: "openai-api-key", severity: "critical", expr: regexp.MustCompile(`\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`)},
	{name: "anthropic-api-key", severity: "critical", expr: regexp.MustCompile(`\bsk-ant-api[0-9]{2}-[A-Za-z0-9_-]{20,}\b`)},
	{name: "huggingface-token", severity: "high", expr: regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,}\b`)},
	{name: "google-oauth-client-secret", severity: "high", expr: regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{20,}\b`)},
	{name: "docker-hub-token", severity: "high", expr: regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_-]{20,}\b`)},
	{name: "datadog-api-key", severity: "high", expr: regexp.MustCompile(`\bdd_api_[A-Za-z0-9]{24,}\b`)},
	{name: "private-key", severity: "critical", expr: regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----`)},
	{name: "google-api-key", severity: "high", expr: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{name: "stripe-secret-key", severity: "critical", expr: regexp.MustCompile(`\b(sk_live|rk_live)_[0-9A-Za-z]{16,}\b`)},
	{name: "stripe-restricted-key", severity: "high", expr: regexp.MustCompile(`\brk_(test|live)_[0-9A-Za-z]{16,}\b`)},
	{name: "sendgrid-api-key", severity: "high", expr: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)},
	{name: "npm-token", severity: "high", expr: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`)},
	{name: "pypi-token", severity: "high", expr: regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{50,}\b`)},
	{name: "twilio-api-key", severity: "high", expr: regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`)},
	{name: "mailgun-api-key", severity: "high", expr: regexp.MustCompile(`\bkey-[0-9a-fA-F]{32}\b`)},
	{name: "heroku-api-key", severity: "high", expr: regexp.MustCompile(`(?i)\bheroku[_-]?api[_-]?key\s*[:=]\s*[0-9a-f-]{30,}\b`)},
	{name: "atlassian-api-token", severity: "high", expr: regexp.MustCompile(`\bATATT[0-9A-Za-z_-]{20,}\b`)},
	{name: "shopify-access-token", severity: "high", expr: regexp.MustCompile(`\bshpat_[0-9a-fA-F]{32}\b`)},
	{name: "shopify-shared-secret", severity: "critical", expr: regexp.MustCompile(`\bshpss_[0-9a-fA-F]{32}\b`)},
	{name: "square-access-token", severity: "critical", expr: regexp.MustCompile(`\bsq0atp-[0-9A-Za-z_-]{22}\b`)},
	{name: "square-oauth-secret", severity: "high", expr: regexp.MustCompile(`\bsq0csp-[0-9A-Za-z_-]{43}\b`)},
	{name: "facebook-access-token", severity: "high", expr: regexp.MustCompile(`\bEAA[0-9A-Za-z]{50,}\b`)},
	{name: "digitalocean-token", severity: "high", expr: regexp.MustCompile(`\bdop_v1_[a-f0-9]{64}\b`)},
	{name: "private-key-base64", severity: "high", expr: regexp.MustCompile(`(?i)\b(private[_-]?key|client[_-]?secret)\s*[:=]\s*[A-Za-z0-9+/=]{32,}`)},
	{name: "database-connection-secret", severity: "high", expr: regexp.MustCompile(`(?i)(postgres|mysql|mongodb|redis)://[^\s:/]+:[^\s@]{6,}@`)},
	{name: "jwt-token", severity: "medium", expr: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
}

var camelCaseBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func isSensitiveURLParameter(name string) bool {
	// Split common snake_case, kebab-case, dotted and camelCase names into
	// semantic words. Match complete words so an innocent key such as
	// "monkey" is not treated as a credential parameter merely because it
	// ends with the letters "key".
	name = camelCaseBoundary.ReplaceAllString(name, `${1}_${2}`)
	words := strings.FieldsFunc(strings.ToLower(name), func(character rune) bool {
		return !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9'))
	})
	for _, word := range words {
		switch word {
		case "token", "secret", "password", "passwd", "pwd", "pass", "auth", "credential", "signature", "sig", "jwt", "key", "apikey", "accesskey", "privatekey":
			return true
		}
	}
	return false
}

// Redact returns a report-safe representation of a source or reference. It
// removes URL user information, masks credential-bearing query parameters,
// and replaces any value recognized by the secret detectors with a fixed
// marker. It intentionally prefers hiding an entire ambiguous value over
// risking disclosure in JSON, SARIF, Markdown, HTML or CI annotations.
func Redact(value string) string {
	if value == "" {
		return value
	}
	parsed, err := url.Parse(value)
	if err != nil {
		if strings.Contains(value, "://") || len(Detect(value)) > 0 {
			return "[REDACTED]"
		}
		return value
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		if strings.Contains(value, "://") || len(Detect(value)) > 0 {
			return "[REDACTED]"
		}
		return value
	}
	changed := false
	if parsed.User != nil {
		parsed.User = nil
		changed = true
	}
	query, queryErr := url.ParseQuery(parsed.RawQuery)
	if queryErr != nil {
		return "[REDACTED]"
	}
	for key, values := range query {
		if isSensitiveURLParameter(key) {
			for index := range values {
				values[index] = "MASKED"
			}
			query[key] = values
			changed = true
			continue
		}
		for index, item := range values {
			if len(Detect(item)) > 0 {
				values[index] = "MASKED"
				changed = true
			}
		}
		query[key] = values
	}
	if parsed.Fragment != "" {
		parsed.Fragment = "MASKED"
		changed = true
	}
	if changed {
		parsed.RawQuery = query.Encode()
		safeURL := parsed.String()
		if len(Detect(safeURL)) > 0 {
			return "[REDACTED]"
		}
		return safeURL
	}
	if len(Detect(value)) > 0 {
		return "[REDACTED]"
	}
	return value
}

func Detect(line string) []Match {
	// NUL bytes are common in binary files, but silently skipping the whole line
	// creates an easy evasion: a credential can be split by one or more NULs.
	// Removing NUL separators lets the normal recognizers inspect the visible
	// credential bytes. Findings contain rule IDs only, never matched values.
	line = strings.ReplaceAll(line, "\x00", "")
	matches := make([]Match, 0)
	for _, candidate := range patterns {
		if candidate.expr.MatchString(line) {
			matches = append(matches, Match{Rule: candidate.name, Severity: candidate.severity})
		}
	}
	if len(matches) == 0 && hasGenericCredentialAssignment(line) {
		matches = append(matches, Match{Rule: "generic-secret-assignment", Severity: "medium"})
	}
	if bearerCredential.MatchString(line) {
		matches = append(matches, Match{Rule: "bearer-token", Severity: "high"})
	}
	for _, candidate := range entropyCandidate.FindAllString(line, -1) {
		if len(candidate) >= 32 && entropy(candidate) >= 4.2 {
			matches = append(matches, Match{Rule: "high-entropy-string", Severity: "medium"})
			break
		}
	}
	return matches
}

func entropy(value string) float64 {
	if value == "" {
		return 0
	}
	counts := make(map[rune]int)
	length := 0
	for _, character := range value {
		counts[character]++
		length++
	}
	result := 0.0
	for _, count := range counts {
		probability := float64(count) / float64(length)
		result -= probability * math.Log2(probability)
	}
	return result
}

func DetectPath(filePath string) []Match {
	name := strings.ToLower(strings.ReplaceAll(filePath, "\\", "/"))
	base := name
	if index := strings.LastIndex(name, "/"); index >= 0 {
		base = name[index+1:]
	}
	rules := []struct {
		match func(string, string) bool
		rule  string
	}{
		{match: func(full, file string) bool {
			if isEnvTemplateFile(file) {
				return false
			}
			return file == ".env" || strings.HasPrefix(file, ".env.") || strings.HasSuffix(file, ".env")
		}, rule: "sensitive-env-file"},
		{match: func(full, file string) bool { return file == ".npmrc" || file == ".pypirc" || file == ".netrc" }, rule: "package-manager-credentials"},
		{match: func(full, file string) bool {
			return strings.Contains(full, ".aws/credentials") || strings.Contains(full, ".config/gcloud/credentials")
		}, rule: "cloud-credentials-file"},
		{match: func(full, file string) bool {
			return strings.Contains(file, "id_rsa") || strings.Contains(file, "id_ed25519") || strings.Contains(file, "id_ecdsa") || strings.Contains(file, "id_dsa")
		}, rule: "private-key-filename"},
		{match: func(full, file string) bool {
			return strings.HasSuffix(file, ".pem") || strings.HasSuffix(file, ".key") || strings.HasSuffix(file, ".p12") || strings.HasSuffix(file, ".pfx") || strings.HasSuffix(file, ".jks")
		}, rule: "private-key-file-extension"},
		{match: func(full, file string) bool {
			return strings.Contains(file, "credentials") || strings.Contains(file, "secret") || strings.Contains(file, "kubeconfig") || strings.Contains(file, "service-account")
		}, rule: "credentials-filename"},
		{match: func(full, file string) bool {
			return strings.HasSuffix(file, ".tfstate") || strings.HasSuffix(file, ".tfstate.backup")
		}, rule: "terraform-state-file"},
	}
	findings := make([]Match, 0)
	for _, candidate := range rules {
		if candidate.match(name, base) {
			findings = append(findings, Match{Rule: candidate.rule, Severity: "high"})
		}
	}
	return findings
}

// isEnvTemplateFile excludes conventional checked-in environment templates from
// filename-only secret warnings. Their contents are still inspected by Detect,
// so a real credential accidentally committed to a template remains detectable.
func isEnvTemplateFile(file string) bool {
	switch file {
	case ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults":
		return true
	default:
		return false
	}
}

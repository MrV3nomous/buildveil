package secret

import (
	"math"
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

var entropyCandidate = regexp.MustCompile(`[A-Za-z0-9_+/=-]{32,}`)

var patterns = []pattern{
	{name: "aws-access-key", severity: "high", expr: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{name: "github-token", severity: "high", expr: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)},
	{name: "slack-token", severity: "high", expr: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{name: "private-key", severity: "critical", expr: regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
	{name: "generic-secret-assignment", severity: "medium", expr: regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd)\b\s*[:=]\s*["']?[^\s"']{12,}`)},
	{name: "google-api-key", severity: "high", expr: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{name: "stripe-secret-key", severity: "critical", expr: regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`)},
	{name: "sendgrid-api-key", severity: "high", expr: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)},
	{name: "npm-token", severity: "high", expr: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{30,}\b`)},
	{name: "pypi-token", severity: "high", expr: regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{50,}\b`)},
}

func Detect(line string) []Match {
	if strings.IndexByte(line, 0) >= 0 {
		return nil
	}
	matches := make([]Match, 0)
	for _, candidate := range patterns {
		if candidate.expr.MatchString(line) {
			matches = append(matches, Match{Rule: candidate.name, Severity: candidate.severity})
		}
	}
	for _, candidate := range entropyCandidate.FindAllString(line, -1) {
		if entropy(candidate) >= 4.5 {
			matches = append(matches, Match{Rule: "high-entropy-string", Severity: "medium"})
			break
		}
	}
	return matches
}

func entropy(value string) float64 {
	if len(value) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	for _, character := range value {
		counts[character]++
	}
	result := 0.0
	length := float64(len([]rune(value)))
	for _, count := range counts {
		probability := float64(count) / length
		result -= probability * math.Log2(probability)
	}
	return result
}

func DetectPath(filePath string) []Match {
	name := strings.ToLower(filePath)
	rules := []struct {
		fragment string
		rule     string
	}{
		{fragment: ".env", rule: "sensitive-env-file"},
		{fragment: "id_rsa", rule: "private-key-filename"},
		{fragment: "id_ed25519", rule: "private-key-filename"},
		{fragment: ".pem", rule: "private-key-file-extension"},
		{fragment: ".key", rule: "private-key-file-extension"},
		{fragment: "credentials", rule: "credentials-filename"},
		{fragment: "secrets", rule: "secrets-filename"},
	}
	findings := make([]Match, 0)
	for _, candidate := range rules {
		if strings.Contains(name, candidate.fragment) {
			findings = append(findings, Match{Rule: candidate.rule, Severity: "high"})
		}
	}
	return findings
}

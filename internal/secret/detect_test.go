package secret

import (
	"strings"
	"testing"
)

func TestDetectRecognisedSecretsWithoutReturningValues(t *testing.T) {
	line := "AWS_ACCESS_KEY_ID=" + "AKIA" + strings.Repeat("A", 16)
	matches := Detect(line)
	if len(matches) != 1 || matches[0].Rule != "aws-access-key" {
		t.Fatalf("unexpected matches: %#v", matches)
	}
}

func TestDetectPrivateKeyMarker(t *testing.T) {
	matches := Detect("-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----")
	if len(matches) != 1 || matches[0].Severity != "critical" {
		t.Fatalf("unexpected matches: %#v", matches)
	}
}

func TestDetectDoesNotAllowNULBytesToHideCredentials(t *testing.T) {
	matches := Detect("api_key=abcdefgh\x00ijklmnop")
	found := false
	for _, match := range matches {
		if match.Rule == "generic-secret-assignment" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected credential split by a NUL byte to be detected, got %#v", matches)
	}
}

func TestDetectSensitiveFilename(t *testing.T) {
	matches := DetectPath("config/.env.production")
	if len(matches) != 1 || matches[0].Rule != "sensitive-env-file" {
		t.Fatalf("unexpected matches: %#v", matches)
	}
}

func TestDetectHighEntropyValue(t *testing.T) {
	matches := Detect("TOKEN=0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_")
	found := false
	for _, match := range matches {
		if match.Rule == "high-entropy-string" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected entropy finding, got %#v", matches)
	}
}

func TestDetectDoesNotFlagConventionalEnvTemplatesByFilename(t *testing.T) {
	for _, name := range []string{
		".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
		"config/.env.example",
	} {
		if matches := DetectPath(name); len(matches) != 0 {
			t.Errorf("expected template filename %q not to trigger path-only detection, got %#v", name, matches)
		}
	}
	if matches := Detect("API_TOKEN=sk-live-" + strings.Repeat("a", 24)); len(matches) == 0 {
		t.Fatal("environment template contents must still be inspected for credentials")
	}
}

func TestDetectJSONCredentialAssignments(t *testing.T) {
	for _, line := range []string{
		`{"password": "synthetic-password-value"}`,
		`{"api_token":"synthetic-token-value"}`,
		`  "client_secret": "synthetic-client-secret"`,
		`{"token":"synthetic-plain-token"}`,
		`{"refreshToken":"synthetic-refresh-token"}`,
		`{"passphrase":"synthetic-passphrase-value"}`,
		`{"APIKey":"synthetic-api-key-value"}`,
		`{"AccessKey":"synthetic-access-key-value"}`,
	} {
		matches := Detect(line)
		found := false
		for _, match := range matches {
			if match.Rule == "generic-secret-assignment" {
				found = true
			}
		}
		if !found {
			t.Errorf("expected JSON credential assignment to be detected: %s (%#v)", line, matches)
		}
	}
}

func TestDetectEncryptedPrivateKeyHeader(t *testing.T) {
	matches := Detect("-----BEGIN ENCRYPTED PRIVATE KEY-----")
	if len(matches) != 1 || matches[0].Rule != "private-key" || matches[0].Severity != "critical" {
		t.Fatalf("encrypted private-key header was not detected: %#v", matches)
	}
}

func TestRedactURLCredentialsAndSensitiveQueryParameters(t *testing.T) {
	value := "https://synthetic-user:synthetic-password@registry.example/image?access_token=short&platform=linux#credential-fragment"
	redacted := Redact(value)
	for _, leaked := range []string{"synthetic-user", "synthetic-password", "access_token=short", "credential-fragment"} {
		if strings.Contains(redacted, leaked) {
			t.Fatalf("sensitive URL component %q leaked in %q", leaked, redacted)
		}
	}
	if !strings.Contains(redacted, "registry.example/image") || !strings.Contains(redacted, "platform=linux") || !strings.Contains(redacted, "access_token=MASKED") {
		t.Fatalf("non-sensitive URL context should remain useful: %q", redacted)
	}
}

func TestRedactRecognizedTokenCompletely(t *testing.T) {
	value := "https://example.test/archive?token=ghp_" + strings.Repeat("a", 30)
	got := Redact(value)
	if strings.Contains(got, "ghp_") || strings.Contains(got, "token=ghp_") {
		t.Fatalf("recognized credential-bearing source leaked its token: %q", got)
	}
}

func TestRedactDoesNotTreatBenignURLKeysAsCredentialNames(t *testing.T) {
	value := "https://example.test/archive?monkey=banana&platform=linux"
	got := Redact(value)
	if got != value {
		t.Fatalf("benign URL parameters should remain unchanged, got %q", got)
	}
}

func TestRedactRecognizesCamelCaseCredentialParameters(t *testing.T) {
	value := "https://example.test/archive?accessToken=short&clientSecret=brief"
	got := Redact(value)
	if strings.Contains(got, "accessToken=short") || strings.Contains(got, "clientSecret=brief") {
		t.Fatalf("camelCase credential parameters were not redacted: %q", got)
	}
}

func TestDetectDoesNotTreatBenignSuffixAsCredentialKey(t *testing.T) {
	for _, line := range []string{
		`{"monkey":"banana123456"}`,
		`compass=direction123456`,
	} {
		for _, match := range Detect(line) {
			if match.Rule == "generic-secret-assignment" {
				t.Errorf("benign key was misclassified as a credential: %q (%#v)", line, match)
			}
		}
	}
}

func TestRedactMalformedRemoteURLFailsClosed(t *testing.T) {
	value := "https://synthetic-user:synthetic-password%ZZ@registry.example/archive?access_token=short"
	got := Redact(value)
	if got != "[REDACTED]" {
		t.Fatalf("malformed credential-bearing URL must be fully redacted, got %q", got)
	}
}

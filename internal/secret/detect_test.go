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

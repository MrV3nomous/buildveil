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

func TestDetectIgnoresBinaryLines(t *testing.T) {
	if matches := Detect("token=abc\x00defghijklmnop"); len(matches) != 0 {
		t.Fatalf("expected no matches, got %#v", matches)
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

package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestDryRunPreviewsIgnoreRulesWithoutChangingFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".dockerignore")
	before := "dist/\n!dist/keep.txt\n"
	if err := os.WriteFile(file, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := Apply(file, []Change{{Path: "private/key.pem", Rule: "private-key-filename"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != before || !strings.Contains(output, "+private/key.pem") {
		t.Fatalf("unexpected dry-run result: %s %q", output, after)
	}
	if strings.Index(output, "+private/key.pem") > strings.Index(output, "!dist/keep.txt") {
		t.Fatal("new ignore rule must be inserted before negation rules")
	}
}

func TestSuggestIgnoresSecretAndSensitiveFiles(t *testing.T) {
	result := scan.Result{Dockerfile: "Dockerfile", IgnoreFile: ".dockerignore", Findings: []scan.Finding{
		{Path: ".env", Rule: "sensitive-env-file"},
		{Path: "config/app.yaml", Rule: "github-token"},
		{Path: "Dockerfile", Rule: "BVF-SECRET-001"},
	}}
	changes := Suggest(result)
	if len(changes) != 2 || changes[0].Path != ".env" || changes[1].Path != "config/app.yaml" {
		t.Fatalf("unexpected suggestions: %#v", changes)
	}
}

func TestSuggestIncludesWasteDirectoriesButRejectsUnsafePaths(t *testing.T) {
	result := scan.Result{
		Dockerfile: "Dockerfile",
		IgnoreFile: ".dockerignore",
		Findings: []scan.Finding{
			{Path: "node_modules/", Rule: "context-waste-directory"},
			{Path: "bad\nname.env", Rule: "sensitive-env-file"},
			{Path: "!important", Rule: "sensitive-env-file"},
		},
	}
	changes := Suggest(result)
	if len(changes) != 1 || changes[0].Path != "node_modules" {
		t.Fatalf("unexpected safe fix suggestions: %#v", changes)
	}
}

func TestDryRunNormalizesCRLFAndUsesSpecificIgnoreFilename(t *testing.T) {
	file := filepath.Join(t.TempDir(), "build.Dockerfile.dockerignore")
	before := ".env\r\ncache/\r\n"
	if err := os.WriteFile(file, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := Apply(file, []Change{{Path: ".env", Rule: "sensitive-env-file"}, {Path: "private/key.pem", Rule: "private-key-filename"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "+.env") {
		t.Fatalf("existing CRLF rule was incorrectly proposed again: %s", output)
	}
	if !strings.Contains(output, "--- a/build.Dockerfile.dockerignore") || !strings.Contains(output, "+private/key.pem") {
		t.Fatalf("specific ignore filename or new rule missing from diff: %s", output)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != before {
		t.Fatal("dry-run modified ignore file")
	}
}

func TestApplyRejectsUnsafeExternallySuppliedChanges(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".dockerignore")
	for _, unsafe := range []string{"../../outside", "safe/../../outside", "/absolute/path", "!important", "bad*.env"} {
		if _, err := Apply(file, []Change{{Path: unsafe}}, true); err == nil {
			t.Errorf("expected unsafe path %q to be rejected", unsafe)
		}
	}
}

func TestApplyDoesNotDuplicateSlashNormalizedRule(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".dockerignore")
	if err := os.WriteFile(file, []byte("/private/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := Apply(file, []Change{{Path: "private", Rule: "sensitive"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "+private") {
		t.Fatalf("slash-normalized rule was duplicated: %s", output)
	}
}

func TestSuggestSkipsSuppressedFindings(t *testing.T) {
	result := scan.Result{
		Dockerfile: "Dockerfile",
		IgnoreFile: ".dockerignore",
		Findings: []scan.Finding{
			{Path: ".env", Rule: "sensitive-env-file", Suppressed: true},
			{Path: "config/private.pem", Rule: "private-key-file-extension", Suppressed: true},
			{Path: "secrets/local.env", Rule: "sensitive-env-file"},
		},
	}
	changes := Suggest(result)
	if len(changes) != 1 || changes[0].Path != "secrets/local.env" {
		t.Fatalf("suppressed findings must not generate remediation: %#v", changes)
	}
}

func TestApplyPreservesCRLFLineEndingsAndIsIdempotent(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".dockerignore")
	before := ".env\r\ncache/\r\n"
	if err := os.WriteFile(file, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}

	changes := []Change{{Path: "exposed-config.txt", Rule: "sensitive-file"}}
	if _, err := Apply(file, changes, false); err != nil {
		t.Fatal(err)
	}

	want := ".env\r\ncache/\r\nexposed-config.txt\r\n"
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("Apply did not preserve CRLF content: got %q, want %q", string(got), want)
	}
	if strings.Contains(strings.ReplaceAll(string(got), "\r\n", ""), "\n") {
		t.Fatal("Apply wrote a lone LF into a CRLF file")
	}

	beforeSecondRun := append([]byte(nil), got...)
	message, err := Apply(file, changes, false)
	if err != nil {
		t.Fatal(err)
	}
	if message != "No new ignore rules required." {
		t.Fatalf("second Apply should be a no-op, got %q", message)
	}
	afterSecondRun, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterSecondRun) != string(beforeSecondRun) {
		t.Fatal("second Apply changed the file")
	}
}

func TestApplyPreservesLFLineEndings(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".dockerignore")
	if err := os.WriteFile(file, []byte(".env\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(file, []Change{{Path: "private/key.pem"}}, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != ".env\nprivate/key.pem\n" {
		t.Fatalf("LF line endings changed unexpectedly: %q", string(got))
	}
}

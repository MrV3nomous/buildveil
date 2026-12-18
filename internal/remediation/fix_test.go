package remediation

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/safeio"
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

func TestApplyAtWritesOnlyWithinScannedRootAndPreservesMode(t *testing.T) {
	rootPath := t.TempDir()
	ignorePath := filepath.Join(rootPath, ".dockerignore")
	if err := os.WriteFile(ignorePath, []byte(".env\r\n"), 0640); err != nil {
		t.Fatal(err)
	}
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	expectedIgnore, err := safeio.LstatBeneathNoSymlinkParents(root, ".dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()

	message, err := ApplyAt(rootPath, ".dockerignore", []Change{{Path: "private/key.pem"}}, false, expectedRoot, expectedIgnore, digestBytes([]byte(".env\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(message, "Added 1 ignore rules") {
		t.Fatalf("unexpected remediation result: %q", message)
	}
	got, err := os.ReadFile(ignorePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != ".env\r\nprivate/key.pem\r\n" {
		t.Fatalf("line endings or content were not preserved: %q", got)
	}
	info, err := os.Stat(ignorePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != expectedIgnore.Mode().Perm() {
		t.Fatalf("existing file permissions were not preserved: got %04o, want %04o", info.Mode().Perm(), expectedIgnore.Mode().Perm())
	}
}

func TestApplyAtRejectsReplacedContextRoot(t *testing.T) {
	parent := t.TempDir()
	rootPath := filepath.Join(parent, "context")
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	moved := filepath.Join(parent, "context-original")
	if err := os.Rename(rootPath, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(rootPath, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyAt(rootPath, ".dockerignore", []Change{{Path: "private/"}}, false, expectedRoot, nil, nil); err == nil {
		t.Fatal("expected replacement of scanned context root to be rejected")
	}
	if _, err := os.Stat(filepath.Join(rootPath, ".dockerignore")); !os.IsNotExist(err) {
		t.Fatalf("replacement context was modified: %v", err)
	}
}

func TestApplyAtRejectsChangedIgnoreFile(t *testing.T) {
	rootPath := t.TempDir()
	ignorePath := filepath.Join(rootPath, ".dockerignore")
	if err := os.WriteFile(ignorePath, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	expectedIgnore, err := safeio.LstatBeneathNoSymlinkParents(root, ".dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	if err := os.WriteFile(ignorePath, []byte("changed content\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyAt(rootPath, ".dockerignore", []Change{{Path: "private/"}}, false, expectedRoot, expectedIgnore, digestBytes([]byte("before\n"))); err == nil {
		t.Fatal("expected changed ignore file to be rejected")
	}
	got, err := os.ReadFile(ignorePath)
	if err != nil || string(got) != "changed content\n" {
		t.Fatalf("concurrent ignore-file update was overwritten: %q %v", got, err)
	}
}

func TestApplyAtRejectsSymlinkedParent(t *testing.T) {
	rootPath := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(rootPath, "docker"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(rootPath, "docker"), filepath.Join(rootPath, "docker-original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rootPath, "docker")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	if _, err := ApplyAt(rootPath, filepath.Join("docker", "Dockerfile.dockerignore"), []Change{{Path: "private/"}}, false, expectedRoot, nil, nil); err == nil {
		t.Fatal("expected symlinked parent directory to be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "Dockerfile.dockerignore")); !os.IsNotExist(err) {
		t.Fatalf("outside directory was modified: %v", err)
	}
}

func TestApplyAtCreatesMissingIgnoreFileWithPrivatePermissions(t *testing.T) {
	rootPath := t.TempDir()
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	if _, err := ApplyAt(rootPath, ".dockerignore", []Change{{Path: "private/"}}, false, expectedRoot, nil, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(rootPath, ".dockerignore")
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "private/\n" {
		t.Fatalf("unexpected newly created ignore file: %q %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("new ignore file must be private, got %04o", info.Mode().Perm())
	}
}

func digestBytes(value []byte) []byte {
	digest := sha256.Sum256(value)
	return append([]byte(nil), digest[:]...)
}

func TestApplyAtRejectsIgnoreContentChangeWithRestoredMetadata(t *testing.T) {
	rootPath := t.TempDir()
	ignorePath := filepath.Join(rootPath, ".dockerignore")
	before := []byte("token=synthetic-value-123456789\n")
	changed := []byte("token=synthetic-value-987654321\n")
	if len(before) != len(changed) {
		t.Fatal("test fixture values must have equal length")
	}
	if err := os.WriteFile(ignorePath, before, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedRoot, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	expectedIgnore, err := safeio.LstatBeneathNoSymlinkParents(root, ".dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	_ = root.Close()
	if err := os.WriteFile(ignorePath, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(ignorePath, expectedIgnore.ModTime(), expectedIgnore.ModTime()); err != nil {
		t.Fatal(err)
	}
	restoredInfo, err := os.Stat(ignorePath)
	if err != nil {
		t.Fatal(err)
	}
	if !safeio.SameSnapshot(expectedIgnore, restoredInfo) {
		t.Skip("filesystem cannot restore the original metadata snapshot precisely")
	}
	if _, err := ApplyAt(rootPath, ".dockerignore", []Change{{Path: "private/"}}, false, expectedRoot, expectedIgnore, digestBytes(before)); err == nil {
		t.Fatal("expected content digest to detect a same-size change with restored timestamps")
	}
	got, err := os.ReadFile(ignorePath)
	if err != nil || !bytes.Equal(got, changed) {
		t.Fatalf("changed ignore file was overwritten: %q %v", got, err)
	}
}

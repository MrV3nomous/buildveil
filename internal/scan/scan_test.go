package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunScansIncludedFilesAndSkipsIgnoredFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM scratch\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".dockerignore"), []byte("ignored.env\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "visible.txt"), []byte("TOKEN=ghp_"+strings.Repeat("x", 36)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ignored.env"), []byte("TOKEN=ghp_"+strings.Repeat("x", 36)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Path != "visible.txt" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestRunDoesNotFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM scratch\n"), 0600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("TOKEN=ghp_"+strings.Repeat("x", 36)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked.txt")); err != nil {
		t.Skip(err)
	}
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if result.FilesInspected != 1 || result.FilesSkipped != 1 {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestDockerfileSpecificIgnoreFileOverridesRootIgnore(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(".dockerignore", "visible.txt\n")
	write("Dockerfile", "FROM scratch\n")
	write("Dockerfile.dockerignore", "ignored.txt\n")
	write("visible.txt", "TOKEN=ghp_"+strings.Repeat("x", 36)+"\n")
	write("ignored.txt", "TOKEN=ghp_"+strings.Repeat("x", 36)+"\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if result.IgnoreFile != "Dockerfile.dockerignore" {
		t.Fatalf("unexpected ignore file: %s", result.IgnoreFile)
	}
	if len(result.Findings) != 1 || result.Findings[0].Path != "visible.txt" {
		t.Fatalf("unexpected result: %#v", result.Findings)
	}
}

func TestDockerfileIsScannedSeparatelyFromContextRules(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".dockerignore"), []byte("Dockerfile\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("ARG TOKEN=ghp_"+strings.Repeat("x", 36)), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Path != "Dockerfile" {
		t.Fatalf("unexpected result: %#v", result.Findings)
	}
}

func TestIgnoredDirectoryIsNotTraversed(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM scratch\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".dockerignore"), []byte("private\n!private/keep.txt\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "private", "keep.txt"), []byte("TOKEN=ghp_"+strings.Repeat("x", 36)), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("ignored directory was traversed: %#v", result.Findings)
	}
}

func TestDockerfileSymlinkIsRejected(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(outside, []byte("FROM scratch"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "Dockerfile")); err != nil {
		t.Skip(err)
	}
	if _, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024}); err == nil {
		t.Fatal("expected symlink Dockerfile to be rejected")
	}
}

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
	if countFindings(result, "github-token", "visible.txt") != 1 {
		t.Fatalf("unexpected result: %#v", result.Findings)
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
	if countFindings(result, "github-token", "visible.txt") != 1 {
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
	if countFindings(result, "github-token", "Dockerfile") != 1 {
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
	if err := os.WriteFile(filepath.Join(root, ".dockerignore"), []byte("private\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "private", "keep.txt"), []byte("TOKEN=ghp_"+strings.Repeat("x", 36)), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if countFindings(result, "github-token", "private/keep.txt") != 0 {
		t.Fatalf("ignored directory content was scanned: %#v", result.Findings)
	}
	for _, item := range result.Files {
		if item.Path == "private/keep.txt" {
			t.Fatal("ignored directory was traversed despite having no negation rules")
		}
	}
	if result.Summary.DirectoriesPruned != 1 {
		t.Fatalf("expected the ignored directory to be pruned, got %#v", result.Summary)
	}
}

func TestRunCanonicalizesSymlinkedAncestorOfContextRoot(t *testing.T) {
	physicalParent := t.TempDir()
	project := filepath.Join(physicalParent, "project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "app.txt"), []byte("safe\n"), 0600); err != nil {
		t.Fatal(err)
	}
	aliasParent := filepath.Join(t.TempDir(), "parent-alias")
	if err := os.Symlink(physicalParent, aliasParent); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	aliasedRoot := filepath.Join(aliasParent, "project")
	result, err := Run(Options{Root: aliasedRoot, ContextOnly: true, MaxFileBytes: 1024})
	if err != nil {
		t.Fatalf("parent alias should be resolved before scanning: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(project)
	if err != nil {
		t.Fatal(err)
	}
	if result.Root != resolved {
		t.Fatalf("expected canonical root %q, got %q", resolved, result.Root)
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

func countFindings(result Result, rule string, path string) int {
	count := 0
	for _, finding := range result.Findings {
		if finding.Rule == rule && finding.Path == path {
			count++
		}
	}
	return count
}

func TestSelectedDockerfileInventoryEntryIsMarkedInspected(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte("FROM scratch\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range result.Files {
		if entry.Path == "Dockerfile" {
			if !entry.Inspected {
				t.Fatal("selected Dockerfile is scanned but inventory entry is not marked inspected")
			}
			return
		}
	}
	t.Fatal("selected Dockerfile is missing from the inventory")
}

func TestRunReportsUncheckedCopyFromAsMediumFinding(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch AS build\nCOPY --from=build /out/app /app\n")

	result, err := Run(Options{
		Root:         root,
		Dockerfile:   "Dockerfile",
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(result.CopyChecks) != 1 {
		t.Fatalf("expected one COPY source check, got %#v", result.CopyChecks)
	}

	check := result.CopyChecks[0]
	if check.Status != "UNCHECKED" || check.Source != "/out/app" || check.Reason == "" {
		t.Fatalf("expected an explained unresolved source, got %#v", check)
	}

	if countFindings(result, "dockerfile-source-unchecked", "Dockerfile") != 1 {
		t.Fatalf("expected one unresolved-source finding, got %#v", result.Findings)
	}

	found := false
	for _, finding := range result.Findings {
		if finding.Rule == "dockerfile-source-unchecked" {
			found = finding.Severity == "medium" && finding.Line == 2
		}
	}

	if !found {
		t.Fatalf("expected a medium-severity finding on Dockerfile line 2, got %#v", result.Findings)
	}
}

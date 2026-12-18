package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MrV3nomous/buildveil/internal/dockerfile"
	"github.com/MrV3nomous/buildveil/internal/safeio"
)

func TestInventoryAccountsForIncludedExcludedFilesAndRuleDecisions(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, ".dockerignore", "private/\n!private/keep.txt\n*.log\n")
	writeFile(t, root, "private/keep.txt", "safe\n")
	writeFile(t, root, "private/drop.txt", "hidden\n")
	writeFile(t, root, "debug.log", "ignored\n")
	writeFile(t, root, "app/main.go", "package app\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024, Top: 5})
	if err != nil {
		t.Fatal(err)
	}
	if result.Summary.IncludedFiles != 4 || result.Summary.ExcludedFiles != 2 {
		t.Fatalf("unexpected inventory totals: %#v", result.Summary)
	}
	var keep, drop FileEntry
	for _, file := range result.Files {
		if file.Path == "private/keep.txt" {
			keep = file
		}
		if file.Path == "private/drop.txt" {
			drop = file
		}
	}
	if !keep.Included || keep.Decision == nil || keep.Decision.Ignored {
		t.Fatalf("expected keep.txt to be re-included: %#v", keep)
	}
	if drop.Included || drop.Decision == nil || !drop.Decision.Ignored {
		t.Fatalf("expected drop.txt to remain excluded: %#v", drop)
	}
}

func TestOversizedIncludedFileMakesScanIncompleteAndVisible(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, "large.txt", strings.Repeat("x", 50))
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 20})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Summary.Incomplete {
		t.Fatal("expected incomplete scan")
	}
	if countFindings(result, "scan-skipped-size-limit", "large.txt") != 1 || countFindings(result, "scan-incomplete", ".") != 1 {
		t.Fatalf("missing incomplete-scan findings: %#v", result.Findings)
	}
}

func TestContextOnlyScanDoesNotRequireDockerfile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".dockerignore", "*.tmp\n")
	writeFile(t, root, "app.txt", "safe\n")
	writeFile(t, root, "skip.tmp", "secret\n")
	result, err := Run(Options{Root: root, ContextOnly: true, MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if result.Dockerfile != "" || result.Summary.IncludedFiles != 2 || result.Summary.ExcludedFiles != 1 {
		t.Fatalf("unexpected context-only result: %#v", result)
	}
}

func TestSymlinkIsListedAsIncludedAndMakesScanIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	outside := filepath.Join(t.TempDir(), "outside-secret.txt")
	if err := os.WriteFile(outside, []byte("token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked.txt")); err != nil {
		t.Skip(err)
	}
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, file := range result.Files {
		if file.Path == "linked.txt" {
			found = file.Included && file.Type == "symlink" && !file.Inspected
		}
	}
	if !found || !result.Summary.Incomplete {
		t.Fatalf("symlink not reported correctly: %#v", result)
	}
}

func TestDockerfileSpecificIgnoreSymlinkIsRejected(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	outside := filepath.Join(t.TempDir(), "outside-ignore")
	if err := os.WriteFile(outside, []byte("*.txt\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "Dockerfile.dockerignore")); err != nil {
		t.Skip(err)
	}
	if _, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024}); err == nil {
		t.Fatal("expected symlinked ignore file to be rejected")
	}
}

func writeFile(t *testing.T, root string, name string, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestIgnoreRuleDiagnosticsFindUnusedAndShadowedRules(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, ".dockerignore", "*.tmp\n*.log\n*.log\nnever.pattern\n")
	writeFile(t, root, "debug.tmp", "temporary\n")
	writeFile(t, root, "audit.log", "log\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if countFindings(result, "ignore-shadowed-rule", ".dockerignore") != 1 {
		t.Fatalf("expected one shadowed rule diagnostic, got %#v", result.Findings)
	}
	if countFindings(result, "ignore-unused-rule", ".dockerignore") != 1 {
		t.Fatalf("expected one unused rule diagnostic, got %#v", result.Findings)
	}
}

func TestContextHygieneFlagsMissingIgnoreAndBroadCopyExposure(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM alpine:3.20\nCOPY . /app\n")
	writeFile(t, root, "app/.env", "TOKEN=not-a-real-token\n")
	writeFile(t, root, "node_modules/package/index.js", "module.exports = 1\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if countFindings(result, "missing-dockerignore", ".dockerignore") != 1 {
		t.Fatalf("expected missing ignore finding, got %#v", result.Findings)
	}
	if countFindings(result, "broad-copy-risk", "Dockerfile") != 1 {
		t.Fatalf("expected broad COPY risk finding, got %#v", result.Findings)
	}
	if countFindings(result, "context-waste-directory", "node_modules/") != 1 {
		t.Fatalf("expected dependency directory hygiene finding, got %#v", result.Findings)
	}
}

func TestContextHygieneDoesNotFlagMissingIgnoreWithoutRiskPaths(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\nCOPY app.txt /app.txt\n")
	writeFile(t, root, "app.txt", "hello\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if countFindings(result, "missing-dockerignore", ".dockerignore") != 0 {
		t.Fatalf("unexpected missing ignore finding: %#v", result.Findings)
	}
}

func TestRunRejectsSymlinkedContextRoot(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "context-link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Run(Options{Root: link, ContextOnly: true, MaxFileBytes: 1024}); err == nil {
		t.Fatal("expected symlinked context root to be rejected")
	}
}

func TestRunStopsWhenContextFileBudgetIsExceeded(t *testing.T) {
	root := t.TempDir()
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("Dockerfile", "FROM scratch\n")
	write("a.txt", "ordinary\n")
	write("z-secret.env", "TOKEN=ghp_123456789012345678901234567890123456\n")

	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024, MaxContextFiles: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Summary.ContextLimitExceeded || !result.Summary.Incomplete {
		t.Fatalf("expected an incomplete budget-limited scan, got %#v", result.Summary)
	}
	found := false
	for _, finding := range result.Findings {
		if finding.Rule == "context-budget-exceeded" && finding.Severity == "high" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected high severity budget finding, got %#v", result.Findings)
	}
	if len(result.Files) > 2 {
		t.Fatalf("scanner continued traversing after context file budget was exceeded: %#v", result.Files)
	}
	stoppedAtBudget := false
	for _, file := range result.Files {
		if strings.Contains(file.InspectionNote, "configured build-context budget") {
			stoppedAtBudget = true
		}
	}
	if !stoppedAtBudget {
		t.Fatalf("expected the inventory to identify the entry that exceeded the budget: %#v", result.Files)
	}
}

func TestRunRejectsUnboundedFileInspectionConfiguration(t *testing.T) {
	root := t.TempDir()
	if _, err := Run(Options{Root: root, ContextOnly: true, MaxFileBytes: maxFileInspectionBytes + 1}); err == nil {
		t.Fatal("expected configured per-file inspection size above the hard cap to be rejected")
	}
}

func TestBroadCopyFindingUsesSelectedDockerfilePath(t *testing.T) {
	instructions := []dockerfile.Instruction{{Name: "COPY", Line: 2, Args: []string{".", "/app"}}}
	files := []FileEntry{{Path: "private/key.pem", Type: "file", Included: true}}
	findings := broadCopyFindings("docker/Production.Dockerfile", instructions, files)
	if len(findings) != 1 || findings[0].Path != "docker/Production.Dockerfile" {
		t.Fatalf("custom Dockerfile path was not preserved: %#v", findings)
	}
}

func TestSelectedDockerfileMetadataIsTraversedInsideIgnoredParent(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".dockerignore", "config/\n")
	writeFile(t, root, "config/build.Dockerfile", "FROM scratch\nCOPY config/build.Dockerfile /Dockerfile\nCOPY config/build.Dockerfile.dockerignore /ignore\nCOPY config/app.txt /app.txt\n")
	writeFile(t, root, "config/build.Dockerfile.dockerignore", "config/\n")
	writeFile(t, root, "config/app.txt", "application input\n")
	result, err := Run(Options{Root: root, Dockerfile: "config/build.Dockerfile", MaxFileBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]bool{}
	for _, file := range result.Files {
		if file.Metadata {
			metadata[file.Path] = file.Included
		}
	}
	if !metadata["config/build.Dockerfile"] || !metadata["config/build.Dockerfile.dockerignore"] {
		t.Fatalf("selected Dockerfile metadata below an ignored parent must be inventoried: %#v", result.Files)
	}
	statuses := map[string]string{}
	for _, check := range result.CopyChecks {
		statuses[check.Source] = check.Status
	}
	if statuses["config/build.Dockerfile"] != "METADATA" || statuses["config/build.Dockerfile.dockerignore"] != "METADATA" || statuses["config/app.txt"] != "EXCLUDED" {
		t.Fatalf("unexpected source classifications under ignored parent: %#v", result.CopyChecks)
	}
}

func TestContextWasteDirectoryFindingIsNotRepeatedForDescendants(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, "node_modules/package/sub/index.js", "module.exports = 1\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, finding := range result.Findings {
		if finding.Rule == "context-waste-directory" {
			count++
			if finding.Path != "node_modules/" {
				t.Fatalf("expected the waste finding at the actual dependency directory, got %#v", finding)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected one finding for the dependency directory, got %d: %#v", count, result.Findings)
	}
}

func TestOpenVerifiedDirectoryRejectsReplacementAfterInventory(t *testing.T) {
	rootPath := t.TempDir()
	original := filepath.Join(rootPath, "app")
	moved := filepath.Join(rootPath, "app-original")
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := safeio.OpenDirectoryRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	expected, err := safeio.LstatBeneathNoSymlinkParents(root, "app")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	if child, file, _, openErr := openVerifiedDirectory(root, "app", expected); openErr == nil {
		if file != nil {
			_ = file.Close()
		}
		if child != nil {
			_ = child.Close()
		}
		t.Fatal("expected replaced directory to be rejected")
	}
}

func TestScanKeepsInProcessFileSnapshotOutOfJSON(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, "app.txt", "stable input\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot os.FileInfo
	for _, entry := range result.Files {
		if entry.Path == "app.txt" {
			snapshot = entry.SourceInfo
			break
		}
	}
	if snapshot == nil {
		t.Fatal("expected an in-process source snapshot for the scanned file")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "SourceInfo") {
		t.Fatalf("in-process filesystem metadata must not be serialized: %s", encoded)
	}
}

func TestIncludedIgnoreMetadataIsContentScanned(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, ".dockerignore", "# API_TOKEN=synthetic-root-ignore-token\n")
	writeFile(t, root, "Dockerfile.dockerignore", "# password: synthetic-specific-ignore-password\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	for path, rule := range map[string]string{
		".dockerignore":           "generic-secret-assignment",
		"Dockerfile.dockerignore": "generic-secret-assignment",
	} {
		found := false
		inspected := false
		for _, entry := range result.Files {
			if entry.Path == path {
				inspected = entry.Inspected
			}
		}
		for _, finding := range result.Findings {
			if finding.Path == path && finding.Rule == rule {
				found = true
				if strings.Contains(finding.Message, "synthetic-") {
					t.Fatalf("credential value leaked through finding: %#v", finding)
				}
			}
		}
		if !inspected || !found {
			t.Errorf("ignore metadata %q was not inspected and detected (inspected=%v, found=%v): %#v", path, inspected, found, result.Findings)
		}
	}
}

func TestOversizedIgnoreMetadataMakesScanIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, ".dockerignore", "# "+strings.Repeat("x", 128)+"\n")
	result, err := Run(Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Summary.Incomplete || countFindings(result, "scan-skipped-size-limit", ".dockerignore") != 1 {
		t.Fatalf("oversized ignore metadata must produce an incomplete result: %#v", result)
	}
}

func TestScanDuringConcurrentDirectorySymlinkReplacementFailsClosed(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	app := filepath.Join(root, "app")
	if err := os.Mkdir(app, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "ordinary.txt"), []byte("safe\n"), 0600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	outsideToken := filepath.Join(outside, ".env")
	if err := os.WriteFile(outsideToken, []byte("TOKEN=ghp_"+strings.Repeat("x", 36)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(root, "app-moved")
	if err := os.Symlink(outside, filepath.Join(root, "symlink-probe")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Remove(filepath.Join(root, "symlink-probe")); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	firstReplacement := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			select {
			case <-firstReplacement:
			default:
				close(firstReplacement)
			}
		}()
		<-start
		for index := 0; index < 40; index++ {
			if err := os.Rename(app, moved); err != nil {
				continue
			}
			if err := os.Symlink(outside, app); err != nil {
				_ = os.Rename(moved, app)
				continue
			}
			select {
			case <-firstReplacement:
			default:
				close(firstReplacement)
			}
			time.Sleep(2 * time.Millisecond)
			_ = os.Remove(app)
			_ = os.Rename(moved, app)
		}
	}()
	close(start)
	<-firstReplacement
	result, scanErr := Run(Options{Root: root, ContextOnly: true, MaxFileBytes: 4096})
	<-done
	if scanErr != nil {
		return // A detected concurrent replacement is a fail-closed outcome.
	}
	for _, file := range result.Files {
		if file.Path == "app/.env" {
			t.Fatalf("scanner traversed a transient symlink target outside the context: %#v", file)
		}
	}
	if countFindings(result, "github-token", "app/.env") != 0 {
		t.Fatalf("scanner inspected a transient outside symlink target: %#v", result.Findings)
	}
}

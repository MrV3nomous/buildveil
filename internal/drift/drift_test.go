package drift

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestAuditDetectsDockerGitAndNPMBoundaryDrift(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture is not portable to Windows")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	writeFile(t, root, ".gitignore", "tracked.env\nlocal.env\n")
	writeFile(t, root, ".npmignore", "README.md\n")
	writeFile(t, root, "package.json", `{"name":"drift-fixture","version":"1.0.0"}`)
	writeFile(t, root, "tracked.env", "TOKEN=redacted\n")
	writeFile(t, root, "local.env", "TOKEN=redacted\n")
	runGit(t, root, "init", "-q")
	runGit(t, root, "config", "user.email", "buildveil@example.invalid")
	runGit(t, root, "config", "user.name", "Buildveil Test")
	runGit(t, root, "add", ".gitignore", ".npmignore", "package.json")
	runGit(t, root, "add", "-f", "tracked.env")
	runGit(t, root, "commit", "-m", "fixture")
	bin := t.TempDir()
	npm := filepath.Join(bin, "npm")
	npmOutput := `[{"files":[{"path":"local.env"},{"path":"package.json"}]}]`
	script := "#!/bin/sh\nprintf '%s' '" + strings.ReplaceAll(npmOutput, "'", "'\\''") + "'\n"
	if err := os.WriteFile(npm, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	result := scan.Result{
		Root: root,
		Files: []scan.FileEntry{
			{Path: "tracked.env", Type: "file", Included: true},
			{Path: "local.env", Type: "file", Included: true},
			{Path: ".gitignore", Type: "file", Included: true},
		},
	}
	report, err := Audit(root, result)
	if err != nil {
		t.Fatal(err)
	}
	if !report.GitAvailable || !report.NPMAvailable {
		t.Fatalf("expected Git and npm integrations: %#v", report)
	}
	if report.DockerIgnored < 2 || report.TrackedIgnored != 1 || report.NPMIgnored != 1 {
		t.Fatalf("unexpected boundary counts: %#v", report)
	}
	for _, finding := range report.Findings {
		if strings.Contains(finding.Message, "TOKEN=redacted") {
			t.Fatalf("finding exposed file content: %#v", finding)
		}
	}
}

func TestParseNPMFilesAcceptsSafePaths(t *testing.T) {
	paths, err := parseNPMFiles([]byte(`[ {"files":[{"path":"package.json"},{"path":"src/app.js"},{"path":"safe\\path/file.js"}]} ]`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"package.json", "src/app.js", "safe/path/file.js"}
	if len(paths) != len(want) {
		t.Fatalf("unexpected npm paths: %#v", paths)
	}
	for index := range want {
		if paths[index] != want[index] {
			t.Fatalf("unexpected npm paths: %#v", paths)
		}
	}
}

func TestParseNPMFilesRejectsUnsafePathsInsteadOfSilentlyDroppingThem(t *testing.T) {
	for _, value := range []string{"../outside", "/absolute", "C:/absolute", `C:\absolute`, `\\server\share`, "nested/../../outside"} {
		input := []byte(`[ {"files":[{"path":"safe.txt"},{"path":"` + value + `"}]} ]`)
		if _, err := parseNPMFiles(input); err == nil {
			t.Errorf("expected unsafe package path %q to fail the audit", value)
		}
	}
}

func TestAuditMarksMissingGitAsIncomplete(t *testing.T) {
	root := t.TempDir()
	runner := func(context.Context, string, string, []string, []byte, int) ([]byte, error) {
		return nil, exec.ErrNotFound
	}
	report, err := audit(root, scan.Result{}, runner)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Incomplete || !hasDriftFinding(report.Findings, "drift-incomplete", "high") {
		t.Fatalf("missing Git must produce an incomplete high-severity audit finding: %#v", report)
	}
}

func hasDriftFinding(findings []Finding, rule, severity string) bool {
	for _, finding := range findings {
		if finding.Rule == rule && finding.Severity == severity {
			return true
		}
	}
	return false
}

func runGit(t *testing.T, root string, args ...string) {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = root
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v: %s", args, err, output)
	}
}

func writeFile(t *testing.T, root string, name string, value string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

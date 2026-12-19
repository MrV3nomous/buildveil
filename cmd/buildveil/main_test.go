package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/integrations"
	"github.com/MrV3nomous/buildveil/internal/policy"
	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestRequireDockerignoreFailsClosedForUnscannedContext(t *testing.T) {
	result := scan.Result{}
	applyPolicy(&result, policy.Config{RequireDockerignore: true})
	found := false
	for _, finding := range result.Findings {
		if finding.Rule == "policy-dockerignore-unverifiable" && finding.Severity == "high" {
			found = true
		}
	}
	if !found {
		t.Fatalf("required Docker ignore policy should fail closed for unscanned contexts: %#v", result.Findings)
	}
}

func TestRenderImageTextEscapesTerminalControls(t *testing.T) {
	input := integrations.ImageReport{
		Image:    "registry.example/image\x1b[2J\nInjected: yes",
		Tools:    []integrations.ToolRun{{Tool: "scanner\x1b[31m", Error: "failed\r\nforged line"}},
		Findings: []integrations.Finding{{Severity: "HIGH", Tool: "scanner", Target: "file\x1b[2K", Message: "bad\nforged"}},
	}
	output := renderImageText(input)
	if strings.ContainsRune(output, '\x1b') || strings.Contains(output, "\nInjected:") || strings.Contains(output, "\nforged") || strings.Contains(output, "\r") {
		t.Fatalf("untrusted terminal controls were not escaped: %q", output)
	}
	if !strings.Contains(output, `\x1b`) || !strings.Contains(output, `\x0a`) {
		t.Fatalf("expected escaped control markers: %q", output)
	}
}

func TestSafeTerminalDocumentPreservesMarkdownButEscapesControls(t *testing.T) {
	input := "# Review\nA recommendation\x1b[2J\nNext line"
	output := safeTerminalDocument(input, 1024)
	if !strings.Contains(output, "# Review\nA recommendation") || strings.ContainsRune(output, '\x1b') {
		t.Fatalf("unexpected terminal-safe Markdown: %q", output)
	}
	if !strings.Contains(output, `\x1b`) {
		t.Fatalf("expected terminal escape sequence to be represented visibly: %q", output)
	}
}

func TestRequiredDockerfilePoliciesEscalateFindingsToHigh(t *testing.T) {
	tests := []struct {
		rule   string
		config policy.Config
	}{
		{rule: "BVF-USER-001", config: policy.Default()},
		{rule: "BVF-HEALTHCHECK-001", config: policy.Config{RequireHealthcheck: true}},
		{rule: "BVF-BASE-001", config: policy.Config{DenyLatestTag: true}},
	}
	for _, test := range tests {
		t.Run(test.rule, func(t *testing.T) {
			result := scan.Result{Findings: []scan.Finding{{Path: "Dockerfile", Rule: test.rule, Severity: "warning", Message: "original diagnostic"}}}
			applyPolicy(&result, test.config)
			if len(result.Findings) != 1 {
				t.Fatalf("expected one finding, got %#v", result.Findings)
			}
			finding := result.Findings[0]
			if finding.Severity != "high" || finding.Suppressed {
				t.Fatalf("required policy must produce an unsuppressed high finding: %#v", finding)
			}
			if !strings.HasPrefix(finding.Message, "Policy violation:") {
				t.Fatalf("expected explicit policy message, got %q", finding.Message)
			}
		})
	}
}

func TestOptionalDockerfilePoliciesSuppressFindings(t *testing.T) {
	result := scan.Result{Findings: []scan.Finding{
		{Path: "Dockerfile", Rule: "BVF-HEALTHCHECK-001", Severity: "info"},
		{Path: "Dockerfile", Rule: "BVF-BASE-001", Severity: "warning"},
	}}
	applyPolicy(&result, policy.Config{})
	for _, finding := range result.Findings {
		if !finding.Suppressed {
			t.Errorf("optional policy finding should be suppressed: %#v", finding)
		}
	}
}

func TestExplicitIgnoreRuleCanSuppressRequiredPolicy(t *testing.T) {
	result := scan.Result{Findings: []scan.Finding{{Path: "Dockerfile", Rule: "BVF-USER-001", Severity: "warning"}}}
	config := policy.Default()
	config.IgnoreRules = []string{"BVF-USER-001"}
	applyPolicy(&result, config)
	if len(result.Findings) != 1 || !result.Findings[0].Suppressed {
		t.Fatalf("explicit rule suppression should be preserved: %#v", result.Findings)
	}
}

func TestApplyBaselineRejectsUnknownFieldsAndTrailingJSON(t *testing.T) {
	for name, content := range map[string]string{
		"unknown-field":  `{"schema_version":"1.0","fingerprints":[],"allow_all":true}`,
		"trailing-value": `{"schema_version":"1.0","fingerprints":[]} {"schema_version":"1.0","fingerprints":[]}`,
		"trailing-text":  `{"schema_version":"1.0","fingerprints":[]} unexpected`,
	} {
		t.Run(name, func(t *testing.T) {
			file := t.TempDir() + string(os.PathSeparator) + "baseline.json"
			if err := os.WriteFile(file, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			if err := applyBaseline(&scan.Result{}, file); err == nil {
				t.Fatal("expected strict baseline parser to reject malformed input")
			}
		})
	}
}

func TestRequiredDockerignorePolicyFindingCanBeBaselined(t *testing.T) {
	root := t.TempDir()
	result, err := scan.Run(scan.Options{Root: root, ContextOnly: true, MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	applyPolicy(&result, policy.Config{RequireDockerignore: true})
	if len(result.Findings) != 1 || result.Findings[0].Rule != "policy-require-dockerignore" {
		t.Fatalf("expected one required-ignore finding: %#v", result.Findings)
	}
	if len(result.Findings[0].Fingerprint) != 64 {
		t.Fatalf("policy finding must use a SHA-256 fingerprint: %#v", result.Findings[0])
	}
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	if err := saveBaseline(result, baseline); err != nil {
		t.Fatal(err)
	}
	fresh := scan.Result{Findings: []scan.Finding{{Path: result.Findings[0].Path, Rule: result.Findings[0].Rule, Severity: result.Findings[0].Severity, Fingerprint: result.Findings[0].Fingerprint}}}
	if err := applyBaseline(&fresh, baseline); err != nil {
		t.Fatalf("policy finding baseline should be readable: %v", err)
	}
	if !fresh.Findings[0].Suppressed {
		t.Fatal("expected baseline to suppress the matching policy finding")
	}
}

func TestExplicitIgnoreCanSuppressDockerignorePolicyFinding(t *testing.T) {
	root := t.TempDir()
	result, err := scan.Run(scan.Options{Root: root, ContextOnly: true, MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	config := policy.Config{RequireDockerignore: true, IgnoreRules: []string{"policy-require-dockerignore"}}
	applyPolicy(&result, config)
	if len(result.Findings) != 1 || !result.Findings[0].Suppressed {
		t.Fatalf("explicit policy finding suppression was not honored: %#v", result.Findings)
	}
}

func TestApplyDriftConfigDefaultsHonorsExplicitOverrides(t *testing.T) {
	config := policy.Config{MaxFileSizeBytes: 2 << 20, FailOn: "medium"}
	flags := flag.NewFlagSet("drift", flag.ContinueOnError)
	maxFileSize := flags.Int64("max-file-size", 4<<20, "")
	failOn := flags.String("fail-on", "high", "")
	if err := flags.Parse([]string{"--max-file-size", "1048576", "--fail-on", "high"}); err != nil {
		t.Fatal(err)
	}
	applyDriftConfigDefaults(flags, maxFileSize, failOn, config)
	if *maxFileSize != 1<<20 || *failOn != "high" {
		t.Fatalf("explicit flags should override config values: max=%d fail-on=%s", *maxFileSize, *failOn)
	}
}

func TestApplyDriftConfigDefaultsUsesConfigWhenFlagsAreUnset(t *testing.T) {
	config := policy.Config{MaxFileSizeBytes: 2 << 20, FailOn: "medium"}
	flags := flag.NewFlagSet("drift", flag.ContinueOnError)
	maxFileSize := flags.Int64("max-file-size", 4<<20, "")
	failOn := flags.String("fail-on", "high", "")
	if err := flags.Parse(nil); err != nil {
		t.Fatal(err)
	}
	applyDriftConfigDefaults(flags, maxFileSize, failOn, config)
	if *maxFileSize != 2<<20 || *failOn != "medium" {
		t.Fatalf("unset flags should inherit config values: max=%d fail-on=%s", *maxFileSize, *failOn)
	}
}

func TestApplyDriftContextDefaultsHonorsExplicitOverrides(t *testing.T) {
	flags := flag.NewFlagSet("drift", flag.ContinueOnError)
	contextSize := flags.Int64("max-context-size", 0, "")
	maxFiles := flags.Int("max-files", 0, "")
	if err := flags.Parse([]string{"--max-context-size", "4096", "--max-files", "12"}); err != nil {
		t.Fatal(err)
	}
	applyDriftContextDefaults(flags, contextSize, maxFiles, policy.Config{MaxContextSizeBytes: 8192, MaxContextFiles: 24})
	if *contextSize != 4096 || *maxFiles != 12 {
		t.Fatalf("explicit context limits were overwritten: size=%d files=%d", *contextSize, *maxFiles)
	}
}

func TestApplyDriftContextDefaultsUsesConfigWhenFlagsAreUnset(t *testing.T) {
	flags := flag.NewFlagSet("drift", flag.ContinueOnError)
	contextSize := flags.Int64("max-context-size", 0, "")
	maxFiles := flags.Int("max-files", 0, "")
	if err := flags.Parse(nil); err != nil {
		t.Fatal(err)
	}
	applyDriftContextDefaults(flags, contextSize, maxFiles, policy.Config{MaxContextSizeBytes: 8192, MaxContextFiles: 24})
	if *contextSize != 8192 || *maxFiles != 24 {
		t.Fatalf("policy context limits were not applied: size=%d files=%d", *contextSize, *maxFiles)
	}
}

func TestRequiredDockerignorePolicyFailsClosedWhenContentChangesWithRestoredTimestamp(t *testing.T) {
	root := t.TempDir()
	ignorePath := filepath.Join(root, ".dockerignore")
	if err := os.WriteFile(ignorePath, []byte("cache/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := scan.Run(scan.Options{Root: root, ContextOnly: true, MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(ignorePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ignorePath, []byte("other/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(ignorePath, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	applyPolicy(&result, policy.Config{RequireDockerignore: true})
	for _, finding := range result.Findings {
		if finding.Rule == "policy-dockerignore-unverifiable" && finding.Severity == "high" {
			return
		}
	}
	t.Fatalf("policy must reject same-size ignore-file content changes even when timestamps are restored: %#v", result.Findings)
}

func TestRequiredDockerignorePolicyRejectsIgnoreFileAppearingAfterScan(t *testing.T) {
	root := t.TempDir()
	result, err := scan.Run(scan.Options{Root: root, ContextOnly: true, MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".dockerignore"), []byte("private/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	applyPolicy(&result, policy.Config{RequireDockerignore: true})
	for _, finding := range result.Findings {
		if finding.Rule == "policy-dockerignore-unverifiable" && finding.Severity == "high" {
			return
		}
	}
	t.Fatalf("a newly appeared ignore file must not satisfy policy for a scan that did not inspect it: %#v", result.Findings)
}

func TestNormalizeCommandArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"empty", nil, []string{"scan", "."}},
		{"direct flags", []string{"--format", "json"}, []string{"scan", "--format", "json"}},
		{"explicit scan", []string{"scan", "."}, []string{"scan", "."}},
		{"tools", []string{"tools"}, []string{"tools"}},
		{"version", []string{"version"}, []string{"version"}},
		{"help", []string{"help"}, []string{"help"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := normalizeCommandArgs(test.args)
			if strings.Join(got, "\x00") != strings.Join(test.want, "\x00") {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestResolveBuildVersion(t *testing.T) {
	tests := []struct {
		name          string
		linkerVersion string
		moduleVersion string
		want          string
	}{
		{
			name:          "linker version takes precedence",
			linkerVersion: "0.2.4",
			moduleVersion: "v0.2.5",
			want:          "0.2.4",
		},
		{
			name:          "linker version strips leading v",
			linkerVersion: "v0.2.4",
			moduleVersion: "v0.2.5",
			want:          "0.2.4",
		},
		{
			name:          "module version is used when linker version is dev",
			linkerVersion: "dev",
			moduleVersion: "v0.2.4",
			want:          "0.2.4",
		},
		{
			name:          "local development build reports dev",
			linkerVersion: "dev",
			moduleVersion: "(devel)",
			want:          "dev",
		},
		{
			name:          "missing build information reports dev",
			linkerVersion: "dev",
			moduleVersion: "",
			want:          "dev",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := resolveBuildVersion(test.linkerVersion, test.moduleVersion)
			if got != test.want {
				t.Fatalf("resolveBuildVersion() = %q, want %q", got, test.want)
			}
		})
	}
}

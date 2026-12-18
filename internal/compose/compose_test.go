package compose

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestComposeScansServicesAndLocalAdditionalContexts(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	writeProjectFile(t, project, "app/Dockerfile", "FROM scratch\n")
	writeProjectFile(t, project, "app/.dockerignore", "*.tmp\n")
	writeProjectFile(t, project, "app/.env", "TOKEN=ghp_123456789012345678901234567890123456\n")
	writeProjectFile(t, project, "assets/private.pem", "-----BEGIN PRIVATE KEY-----\n")
	writeProjectFile(t, project, "worker/Dockerfile", "FROM scratch\n")
	payload := `{"services":{"api":{"build":{"context":"./app","dockerfile":"Dockerfile","additional_contexts":{"assets":"./assets","remote":"https://example.com/context.git"}}},"worker":{"build":"./worker"},"web":{"image":"nginx"}}}`
	report, err := runProject(project, []string{"compose.yaml"}, scan.Options{MaxFileBytes: 4096, Top: 5}, fixtureResolver(payload))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Services) != 2 {
		t.Fatalf("expected two build services, got %#v", report.Services)
	}
	if report.Services[0].Name != "api" || report.Services[0].Result.Summary.IncludedFiles == 0 {
		t.Fatalf("primary service context was not scanned: %#v", report.Services[0])
	}
	if len(report.Services[0].AdditionalContexts) != 1 || report.Services[0].AdditionalContexts[0].Name != "assets" {
		t.Fatalf("local additional context was not scanned: %#v", report.Services[0].AdditionalContexts)
	}
	if len(report.Services[0].Warnings) == 0 {
		t.Fatal("expected remote additional-context warning")
	}
	if report.Combined.Summary.IncludedFiles == 0 || len(report.Combined.Findings) == 0 {
		t.Fatalf("combined report missing scan results: %#v", report.Combined)
	}
}

func TestResolveBuildsDockerComposeConfigInvocation(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	writeProjectFile(t, project, "compose.override.yaml", "services: {}\n")
	definitions, warnings, err := resolve(project, []string{"compose.yaml", "compose.override.yaml"}, func(ctx context.Context, directory string, args []string) ([]byte, error) {
		absoluteProject, absErr := filepath.Abs(project)
		if absErr != nil {
			t.Fatal(absErr)
		}
		if directory != absoluteProject {
			t.Fatalf("unexpected Compose working directory: %s", directory)
		}
		want := []string{"compose", "-f", filepath.Join(absoluteProject, "compose.yaml"), "-f", filepath.Join(absoluteProject, "compose.override.yaml"), "config", "--format", "json"}
		if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
			t.Fatalf("unexpected Docker Compose arguments: %#v", args)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("expected Compose command timeout")
		}
		return []byte(`{"services":{"api":{"build":{"context":"./service","dockerfile":"Dockerfile"}}}}`), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 || len(definitions) != 1 {
		t.Fatalf("unexpected Compose resolution: definitions=%#v warnings=%#v", definitions, warnings)
	}
	if definitions[0].Name != "api" || definitions[0].Context != filepath.Join(project, "service") {
		t.Fatalf("unexpected Compose service definition: %#v", definitions[0])
	}
}

func TestResolveRejectsMissingComposeFileArgument(t *testing.T) {
	if _, _, err := Resolve(t.TempDir(), nil); err == nil {
		t.Fatal("expected error when Compose file list is empty")
	}
}

func writeProjectFile(t *testing.T, root string, name string, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestComposeAnalyzesInlineDockerfiles(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	writeProjectFile(t, project, "app/data.txt", "build input\n")
	payload := `{"services":{"api":{"build":{"context":"./app","dockerfile_inline":"FROM scratch\nCOPY data.txt /data.txt\nCOPY absent.txt /absent.txt\nENV API_TOKEN=ghp_123456789012345678901234567890123456","args":{"DEPLOY_TOKEN":"ghp_abcdefghijklmnopqrstuvwxyz1234567890"}}}}}`
	report, err := runProject(project, []string{"compose.yaml"}, scan.Options{MaxFileBytes: 4096, Top: 5}, fixtureResolver(payload))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Services) != 1 {
		t.Fatalf("expected one service, got %d", len(report.Services))
	}
	service := report.Services[0]
	if len(service.Result.CopyChecks) != 2 {
		t.Fatalf("expected inline COPY source checks, got %#v", service.Result.CopyChecks)
	}
	if service.Result.CopyChecks[0].Status != "OK" || service.Result.CopyChecks[1].Status != "MISSING" {
		t.Fatalf("unexpected inline COPY checks: %#v", service.Result.CopyChecks)
	}
	if len(service.Result.Findings) < 2 {
		t.Fatalf("expected inline Dockerfile and build-argument secret findings: %#v", service.Result.Findings)
	}
	for _, finding := range service.Result.Findings {
		if strings.Contains(finding.Message, "ghp_") || strings.Contains(finding.Path, "ghp_") {
			t.Fatalf("secret value leaked into Compose result: %#v", finding)
		}
	}
	for _, warning := range service.Warnings {
		if strings.Contains(warning, "inline Dockerfile") {
			t.Fatalf("inline Dockerfile should be analyzed, not warned as unsupported: %s", warning)
		}
	}
}

func TestComposeInlineDockerfileReportsUncheckedCopySourcesAsMediumFindings(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	payload := `{"services":{"api":{"build":{"context":".","dockerfile_inline":"FROM scratch\nCOPY --from=build /out /app"}}}}`
	report, err := runProject(project, []string{"compose.yaml"}, scan.Options{MaxFileBytes: 4096}, fixtureResolver(payload))
	if err != nil {
		t.Fatal(err)
	}
	service := report.Services[0]
	if len(service.Result.CopyChecks) != 1 || service.Result.CopyChecks[0].Status != "UNCHECKED" {
		t.Fatalf("expected one unresolved inline COPY source: %#v", service.Result.CopyChecks)
	}
	if !hasFinding(service.Result.Findings, "dockerfile-source-unchecked", "medium") {
		t.Fatalf("inline unresolved source must produce a medium finding: %#v", service.Result.Findings)
	}
	if !hasFinding(report.Combined.Findings, "dockerfile-source-unchecked", "medium") {
		t.Fatalf("combined Compose report lost the unresolved-source finding: %#v", report.Combined.Findings)
	}
}

func fixtureResolver(payload string) resolver {
	return func(projectDir string, composeFiles []string) ([]ServiceDefinition, []string, error) {
		return resolve(projectDir, composeFiles, func(ctx context.Context, directory string, args []string) ([]byte, error) {
			return []byte(payload), nil
		})
	}
}

func TestComposePreservesBuildArgumentFindingsAfterContextScan(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	writeProjectFile(t, project, "app/Dockerfile", "FROM scratch\n")
	payload := `{"services":{"api":{"build":{"context":"./app","args":{"DEPLOY_TOKEN":"synthetic-secret-value-123456"}}}}}`
	report, err := runProject(project, []string{"compose.yaml"}, scan.Options{MaxFileBytes: 4096}, fixtureResolver(payload))
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, finding := range report.Services[0].Result.Findings {
		if finding.Rule == "compose-build-arg-secret" {
			found = true
		}
		if strings.Contains(finding.Message, "synthetic-secret-value") || strings.Contains(finding.Path, "synthetic-secret-value") {
			t.Fatalf("build argument value leaked: %#v", finding)
		}
	}
	if !found {
		t.Fatalf("build argument finding was lost after context scan: %#v", report.Services[0].Result.Findings)
	}
	if len(report.Combined.Findings) == 0 {
		t.Fatal("combined report did not preserve the build-argument finding")
	}
}

func TestComposeScanFailureIsHighSeverityAndPreservesBuildArguments(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	payload := `{"services":{"api":{"build":{"context":"./missing","args":{"DEPLOY_TOKEN":"synthetic-secret-value-123456"}}}}}`
	report, err := runProject(project, []string{"compose.yaml"}, scan.Options{MaxFileBytes: 4096}, fixtureResolver(payload))
	if err != nil {
		t.Fatal(err)
	}
	service := report.Services[0]
	if !service.Result.Summary.Incomplete {
		t.Fatal("failed primary scan must mark service result incomplete")
	}
	var failed, secretFinding bool
	for _, finding := range service.Result.Findings {
		failed = failed || (finding.Rule == "compose-context-scan-failed" && finding.Severity == "high")
		secretFinding = secretFinding || finding.Rule == "compose-build-arg-secret"
	}
	if !failed || !secretFinding {
		t.Fatalf("expected fail-closed context finding and preserved build-arg finding: %#v", service.Result.Findings)
	}
	if !hasFinding(report.Combined.Findings, "compose-context-scan-failed", "high") {
		t.Fatal("combined report lost high-severity scan failure")
	}
}

func TestComposeAdditionalContextFailurePathIsPrefixedExactlyOnce(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	payload := `{"services":{"api":{"build":{"context":".","additional_contexts":{"assets":"./missing-assets"}}}}}`
	report, err := runProject(project, []string{"compose.yaml"}, scan.Options{MaxFileBytes: 4096}, fixtureResolver(payload))
	if err != nil {
		t.Fatal(err)
	}
	var failure *scan.Finding
	for index := range report.Combined.Findings {
		if report.Combined.Findings[index].Rule == "compose-additional-context-scan-failed" {
			failure = &report.Combined.Findings[index]
			break
		}
	}
	if failure == nil {
		t.Fatalf("expected additional-context failure finding: %#v", report.Combined.Findings)
	}
	if failure.Path != "api/additional/assets" {
		t.Fatalf("additional-context failure path was not prefixed exactly once: %q", failure.Path)
	}
}

func TestComposeRemoteBuildContextIsIncompleteAndHighSeverity(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	payload := `{"services":{"api":{"build":{"context":"https://example.com/repository.git"}}}}`
	report, err := runProject(project, []string{"compose.yaml"}, scan.Options{MaxFileBytes: 4096}, fixtureResolver(payload))
	if err != nil {
		t.Fatal(err)
	}
	service := report.Services[0]
	if !service.Result.Summary.Incomplete || !hasFinding(service.Result.Findings, "compose-context-unscanned", "high") {
		t.Fatalf("remote context must not produce a clean result: %#v", service.Result)
	}
	if !hasFinding(report.Combined.Findings, "compose-context-unscanned", "high") {
		t.Fatal("combined result must expose unscanned remote context")
	}
}

func hasFinding(findings []scan.Finding, rule, severity string) bool {
	for _, finding := range findings {
		if finding.Rule == rule && finding.Severity == severity {
			return true
		}
	}
	return false
}

func TestResolveRejectsMalformedBuildArguments(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	payload := `{"services":{"api":{"build":{"context":".","args":42}}}}`
	if _, _, err := resolve(project, []string{"compose.yaml"}, func(context.Context, string, []string) ([]byte, error) { return []byte(payload), nil }); err == nil {
		t.Fatal("expected unsupported build args shape to fail resolution")
	}
}

func TestResolveRejectsMalformedAdditionalContextEntries(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	payload := `{"services":{"api":{"build":{"context":".","additional_contexts":["invalid-entry"]}}}}`
	if _, _, err := resolve(project, []string{"compose.yaml"}, func(context.Context, string, []string) ([]byte, error) { return []byte(payload), nil }); err == nil {
		t.Fatal("expected malformed additional context entry to fail resolution")
	}
}

func TestResolvePreservesNumericSecretBuildArgumentsForKeyDetection(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	payload := `{"services":{"api":{"build":{"context":".","args":{"DEPLOY_TOKEN":123456789012345}}}}}`
	definitions, _, err := resolve(project, []string{"compose.yaml"}, func(context.Context, string, []string) ([]byte, error) { return []byte(payload), nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(definitions) != 1 || len(definitions[0].buildArguments) != 1 || definitions[0].buildArguments[0] != "DEPLOY_TOKEN=123456789012345" {
		t.Fatalf("secret-like numeric build argument was lost: %#v", definitions)
	}
}

func TestResolveRejectsComposeConfigWithoutServicesObject(t *testing.T) {
	project := t.TempDir()
	writeProjectFile(t, project, "compose.yaml", "services: {}\n")
	if _, _, err := resolve(project, []string{"compose.yaml"}, func(context.Context, string, []string) ([]byte, error) {
		return []byte(`{"name":"project"}`), nil
	}); err == nil {
		t.Fatal("expected Compose config without a services object to be rejected")
	}
}

func TestSyncSuppressionsUpdatesServiceAndAdditionalContextJSONResults(t *testing.T) {
	report := Report{
		Services: []ServiceResult{{
			Name:   "api",
			Result: scan.Result{Findings: []scan.Finding{{Path: "Dockerfile", Line: 4, Rule: "dockerfile-secret", Severity: "high", Fingerprint: fingerprint("Dockerfile", 4, "dockerfile-secret")}}},
			AdditionalContexts: []ContextResult{{
				Name:   "assets",
				Result: scan.Result{Findings: []scan.Finding{{Path: "private.pem", Line: 0, Rule: "secret-filename", Severity: "high", Fingerprint: fingerprint("private.pem", 0, "secret-filename")}}},
			}},
		}},
	}

	combined := Combine(report)
	if len(combined.Findings) != 2 {
		t.Fatalf("expected service and additional-context findings, got %#v", combined.Findings)
	}
	for index := range combined.Findings {
		combined.Findings[index].Suppressed = true
	}

	SyncSuppressions(&report, combined)
	if !report.Services[0].Result.Findings[0].Suppressed {
		t.Fatal("combined baseline suppression was not reflected in the service result")
	}
	if !report.Services[0].AdditionalContexts[0].Result.Findings[0].Suppressed {
		t.Fatal("combined baseline suppression was not reflected in the additional-context result")
	}
}

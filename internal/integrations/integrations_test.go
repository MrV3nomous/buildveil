package integrations

import (
	"encoding/json"
	"os"
	"path/filepath"

	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestParseTrivyRedactsSecretMatches(t *testing.T) {
	payload := map[string]any{
		"Results": []any{map[string]any{
			"Target":            "app.env",
			"Vulnerabilities":   []any{map[string]any{"VulnerabilityID": "CVE-2026-0001", "PkgName": "libx", "Severity": "HIGH", "Title": "Sample issue", "FixedVersion": "2.0"}},
			"Secrets":           []any{map[string]any{"RuleID": "aws-access-key-id", "Title": "AWS Access Key", "Severity": "CRITICAL", "StartLine": 12, "Match": "AKIA1234567890123456"}},
			"Misconfigurations": []any{map[string]any{"ID": "AVD-TEST-0001", "Title": "Unsafe setting", "Severity": "MEDIUM", "Message": "A configuration should be changed", "CauseMetadata": map[string]any{"Resource": "Dockerfile", "StartLine": 8}}},
		}},
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	findings, summary, parseErr := parseTrivy(string(data), "image:tag")
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if len(findings) != 3 || !strings.Contains(summary, "3 findings") {
		t.Fatalf("unexpected parse result: %#v %s", findings, summary)
	}
	for _, finding := range findings {
		if strings.Contains(finding.Message, "AKIA") || strings.Contains(finding.Message, "1234567890123456") {
			t.Fatalf("secret value leaked into finding: %#v", finding)
		}
	}
	if findings[0].Rule != "CVE-2026-0001" || findings[1].Line != 12 || findings[2].Rule != "AVD-TEST-0001" {
		t.Fatalf("unexpected finding details: %#v", findings)
	}
}

func TestParseHadolintJSON(t *testing.T) {
	findings, summary, parseErr := parseHadolint(`[{"line":4,"level":"warning","code":"DL3007","message":"Using latest is prone to errors","file":"Dockerfile"}]`, "Dockerfile")
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if len(findings) != 1 || findings[0].Rule != "DL3007" || findings[0].Severity != "medium" || findings[0].Line != 4 {
		t.Fatalf("unexpected Hadolint result: %#v", findings)
	}
	if !strings.Contains(summary, "1 Dockerfile diagnostics") {
		t.Fatalf("unexpected summary: %s", summary)
	}
}

func TestParseDockleJSON(t *testing.T) {
	findings, summary, parseErr := parseDockle(`{"summary":{"fatal":1,"warn":1,"info":0,"pass":2},"details":[{"code":"CIS-DI-0001","title":"Create a user for the container","level":"FATAL","alerts":["Last user should not be root"]},{"code":"CIS-DI-0002","title":"Use a trusted base image","level":"WARN","alerts":[]},{"code":"CIS-DI-0003","title":"Safe","level":"PASS","alerts":[]}]}`, "image:tag")
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if len(findings) != 2 || findings[0].Rule != "CIS-DI-0001" || findings[0].Severity != "critical" || findings[1].Severity != "medium" {
		t.Fatalf("unexpected Dockle parse result: %#v", findings)
	}
	if strings.Contains(summary, "2 findings") == false || strings.Contains(findings[0].Message, "Last user") {
		t.Fatalf("Dockle output should be summarized without raw alert details: %s %#v", summary, findings)
	}
}

func TestNormalizeSeverity(t *testing.T) {
	values := map[string]string{"CRITICAL": "critical", "ERROR": "high", "WARNING": "medium", "LOW": "low", "UNKNOWN": "high", "": "high"}
	for input, expected := range values {
		if actual := normalizeSeverity(input); actual != expected {
			t.Errorf("%s: expected %s, got %s", input, expected, actual)
		}
	}
}

func TestScanImageRejectsUnknownScanner(t *testing.T) {
	if _, err := ScanImage("example:latest", []string{"unknown-tool"}); err == nil {
		t.Fatal("expected unknown scanner to be rejected")
	}
}

func TestScanImageRejectsArgumentInjectionAndMalformedReferences(t *testing.T) {
	for _, image := range []string{"--help", "example/app\n--format=json", " example/app:tag", "example/app:tag ", `example/app|cat`} {
		if _, err := ScanImage(image, []string{"trivy"}); err == nil {
			t.Errorf("expected invalid image reference %q to be rejected", image)
		}
	}
}

func TestParsersAcceptRecognizedEmptyResults(t *testing.T) {
	if findings, _, err := parseTrivy(`{"Results":[]}`, "image:tag"); err != nil || len(findings) != 0 {
		t.Fatalf("valid empty Trivy report was rejected: %#v %v", findings, err)
	}
	if findings, _, err := parseSARIF(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Docker Scout"}},"results":[]}]}`, "image:tag"); err != nil || len(findings) != 0 {
		t.Fatalf("valid empty SARIF report was rejected: %#v %v", findings, err)
	}
}

func TestParseSARIF(t *testing.T) {
	payload := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Docker Scout"}},"results":[{"ruleId":"CVE-TEST-1","level":"error","message":{"text":"A vulnerable package"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"pkg/app"},"region":{"startLine":9}}}]}]}]}`
	findings, summary, parseErr := parseSARIF(payload, "example:latest")
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if len(findings) != 1 || findings[0].Rule != "CVE-TEST-1" || findings[0].Severity != "high" || findings[0].Target != "pkg/app" || findings[0].Line != 9 {
		t.Fatalf("unexpected SARIF parse result: %#v", findings)
	}
	if !strings.Contains(summary, "1 SARIF findings") {
		t.Fatalf("unexpected summary: %s", summary)
	}
}

func TestParseBuildxDiagnostics(t *testing.T) {
	findings := parseBuildxDiagnostics("JSONArgsRecommended - JSON arguments recommended\nDockerfile:7\n--------------------\n")
	if len(findings) != 1 || findings[0].Rule != "JSONArgsRecommended" || findings[0].Line != 7 || findings[0].Severity != "medium" {
		t.Fatalf("unexpected Buildx diagnostic parse: %#v", findings)
	}
	if strings.Contains(findings[0].Message, "JSON arguments recommended") {
		t.Fatal("Buildx excerpt should not be copied into diagnostics")
	}
}

func TestBuildxCheckInvokesCheckWithoutBuilding(t *testing.T) {
	root := t.TempDir()
	dockerfile := filepath.Join(root, "Dockerfile")
	if err := os.WriteFile(dockerfile, []byte("FROM scratch\n"), 0600); err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	installIntegrationTestHelper(t, bin, "docker", "buildx")
	t.Setenv("BUILDVEIL_TEST_ARGS_FILE", argsFile)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	run, err := BuildxCheckDockerfile(root, dockerfile)
	if err != nil {
		t.Fatal(err)
	}
	if run.ExitCode != 1 || run.Error != "" || len(run.Findings) != 1 {
		t.Fatalf("unexpected Buildx check result: %#v", run)
	}

	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(args) != 7 {
		t.Fatalf("unexpected Buildx arguments: %#v", args)
	}
	wantPrefix := []string{"buildx", "build", "--check", "--progress=plain", "--file"}
	for index, expected := range wantPrefix {
		if args[index] != expected {
			t.Fatalf("argument %d: expected %q, got %q", index, expected, args[index])
		}
	}
	if filepath.Clean(args[5]) != filepath.Clean(dockerfile) {
		t.Fatalf("unexpected Dockerfile argument: %q", args[5])
	}
	expectedContext, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	expectedContext, err = filepath.Abs(expectedContext)
	if err != nil {
		t.Fatal(err)
	}

	if filepath.Clean(args[6]) != filepath.Clean(expectedContext) {
		t.Fatalf(
			"unexpected context argument: got %q, want canonical context %q",
			args[6],
			expectedContext,
		)
	}
}

func TestParseDiveCIResults(t *testing.T) {
	findings, summary, parseErr := parseDive("efficiency: 91.25 %\nwastedBytes: 142355 bytes\nResult:FAIL [Total:3] [Failed:1]", "example:latest")
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if len(findings) != 1 || findings[0].Rule != "DIVE-EFFICIENCY-001" || findings[0].Severity != "medium" {
		t.Fatalf("unexpected failed Dive result: %#v", findings)
	}
	if !strings.Contains(findings[0].Message, "91.25%") || !strings.Contains(summary, "failed") {
		t.Fatalf("Dive metrics were not parsed: %s %#v", summary, findings)
	}
	passed, _, parseErr := parseDive("efficiency: 99.9 %\nwastedBytes: 0 bytes\nResult:PASS [Total:3] [Failed:0]", "example:latest")
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if len(passed) != 0 {
		t.Fatalf("expected passing Dive result to have no findings: %#v", passed)
	}
}

func TestValidateSBOMFormats(t *testing.T) {
	if err := validateSBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), "cyclonedx-json"); err != nil {
		t.Fatal(err)
	}
	if err := validateSBOM([]byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[]}`), "spdx-json"); err != nil {
		t.Fatal(err)
	}
	if err := validateSBOM([]byte(`{"components":[]}`), "cyclonedx-json"); err == nil {
		t.Fatal("expected malformed CycloneDX metadata to be rejected")
	}
	if err := validateSBOM([]byte(`not json`), "spdx-json"); err == nil {
		t.Fatal("expected invalid JSON to be rejected")
	}
}

func TestScanContextStagesOnlyIncludedFilesAndRedactsSecrets(t *testing.T) {
	root := t.TempDir()
	includedContent := "safe content\n"
	excludedContent := "TOKEN=do-not-stage-this-value\n"
	if err := os.WriteFile(filepath.Join(root, "included.txt"), []byte(includedContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte(excludedContent), 0600); err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	installIntegrationTestHelper(t, bin, "trivy", "trivy-context")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	files := []scan.FileEntry{
		{Path: "included.txt", Type: "file", Included: true, Size: int64(len(includedContent))},
		{Path: ".env", Type: "file", Included: false, Size: int64(len(excludedContent))},
	}
	run, err := ScanContext(root, files, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if run.Error != "" || run.ExitCode != 0 || len(run.Findings) != 1 {
		t.Fatalf("unexpected Trivy filesystem result: %#v", run)
	}
	if run.Findings[0].Target != "included.txt" || run.Findings[0].Rule != "generic-api-key" {
		t.Fatalf("unexpected Trivy filesystem finding: %#v", run.Findings[0])
	}
	if strings.Contains(run.Summary, "do-not-leak-this") || strings.Contains(run.Findings[0].Message, "do-not-leak-this") {
		t.Fatal("secret value leaked into Trivy filesystem result")
	}
}

func TestSafeExternalMessageRedactsCredentialLikeValues(t *testing.T) {
	for _, value := range []string{
		"Finding contained AKIA1234567890123456",
		"api_key=abcdefghijklmnopqrstuvwxyz1234567890",
	} {
		output := safeExternalMessage(value)
		if strings.Contains(output, "AKIA1234567890123456") || strings.Contains(output, "abcdefghijklmnopqrstuvwxyz1234567890") {
			t.Fatalf("external scanner message leaked credential-like text: %q", output)
		}
	}
}

func TestAssessImageRiskIncludesFindingsAndMutableReferences(t *testing.T) {
	score, level, factors := assessImageRisk("example/app:latest", []Finding{
		{Tool: "trivy", Rule: "CVE-TEST-1", Severity: "critical"},
		{Tool: "dockle", Rule: "CIS-DI-0001", Severity: "high"},
	})
	if score != 50 || level != "high" || len(factors) != 3 {
		t.Fatalf("unexpected image risk assessment: score=%d level=%s factors=%#v", score, level, factors)
	}
	pinnedScore, pinnedLevel, pinnedFactors := assessImageRisk("example/app@sha256:abc", nil)
	if pinnedScore != 0 || pinnedLevel != "minimal" || len(pinnedFactors) != 0 {
		t.Fatalf("pinned image without findings should have no heuristic risk factors: %d %s %#v", pinnedScore, pinnedLevel, pinnedFactors)
	}
}

func TestRunToolRejectsUnknownToolsAndMissingArguments(t *testing.T) {
	if status, err := RunTool("unknown", []string{"--help"}); err == nil || status != 2 {
		t.Fatalf("expected unknown tool to fail with status 2, got %d, %v", status, err)
	}
	if status, err := RunTool("trivy", nil); err == nil || status != 2 {
		t.Fatalf("expected missing arguments to fail with status 2, got %d, %v", status, err)
	}
}

func TestRunToolPassesArgumentsAndExitStatus(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	installIntegrationTestHelper(t, bin, "docksec", "record-exit-7")
	t.Setenv("BUILDVEIL_TEST_ARGS_FILE", argsFile)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	status, err := RunTool("docksec", []string{"--scan-only", "Dockerfile"})
	if err != nil {
		t.Fatal(err)
	}
	if status != 7 {
		t.Fatalf("expected upstream exit status 7, got %d", status)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "--scan-only\nDockerfile\n" {
		t.Fatalf("unexpected forwarded arguments: %q", data)
	}
}

func TestRunDockerProductAliasesPrefixSubcommands(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	installIntegrationTestHelper(t, bin, "docker", "record-success")
	t.Setenv("BUILDVEIL_TEST_ARGS_FILE", argsFile)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	status, err := RunTool("docker-scout", []string{"cves", "--help"})
	if err != nil || status != 0 {
		t.Fatalf("unexpected Docker Scout passthrough result: %d, %v", status, err)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "scout\ncves\n--help\n" {
		t.Fatalf("unexpected Docker Scout arguments: %q", data)
	}

	status, err = RunTool("docker-buildx", []string{"build", "--check", "."})
	if err != nil || status != 0 {
		t.Fatalf("unexpected Buildx passthrough result: %d, %v", status, err)
	}
	data, err = os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "buildx\nbuild\n--check\n.\n" {
		t.Fatalf("unexpected Buildx arguments: %q", data)
	}
}

func TestScannerParsersRejectUnrecognizedSuccessfulOutput(t *testing.T) {
	parsers := []struct {
		name string
		fn   func(string, string) ([]Finding, string, error)
	}{
		{"trivy", parseTrivy},
		{"dockle", parseDockle},
		{"hadolint", parseHadolint},
		{"sarif", parseSARIF},
		{"dive", parseDive},
	}
	for _, parser := range parsers {
		t.Run(parser.name, func(t *testing.T) {
			if _, _, err := parser.fn(`{}`, "target"); err == nil {
				t.Fatal("expected incomplete scanner output to be rejected")
			}
		})
	}
	if _, _, err := parseHadolint(`null`, "Dockerfile"); err == nil {
		t.Fatal("expected null Hadolint output to be rejected")
	}
	for name, parserInput := range map[string]struct {
		fn   func(string, string) ([]Finding, string, error)
		data string
	}{
		"trivy-empty-result-object": {parseTrivy, `{"Results":[{}]}`},
		"dockle-empty-details":      {parseDockle, `{"summary":{},"details":[]}`},
		"sarif-missing-driver":      {parseSARIF, `{"version":"2.1.0","runs":[{"results":[]}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parserInput.fn(parserInput.data, "target"); err == nil {
				t.Fatal("expected malformed structured output to be rejected")
			}
		})
	}
}

func TestParseTrivyRejectsNullOrWrongTypeResults(t *testing.T) {
	for _, output := range []string{
		`{"Results":null}`,
		`{"Results":{}}`,
		`{"Results":"none"}`,
	} {
		t.Run(output, func(t *testing.T) {
			if _, _, err := parseTrivy(output, "image:tag"); err == nil {
				t.Fatal("expected malformed Trivy Results shape to be rejected")
			}
		})
	}
	if findings, _, err := parseTrivy(`{"Results":[]}`, "image:tag"); err != nil || len(findings) != 0 {
		t.Fatalf("a structurally valid empty Trivy result should be accepted: %#v %v", findings, err)
	}
}

func TestImageScanMarksMalformedSuccessfulScannerOutputAsError(t *testing.T) {
	bin := t.TempDir()
	installIntegrationTestHelper(t, bin, "trivy", "malformed-trivy")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	report, err := ScanImage("example/app:1.0", []string{"trivy"})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Tools) != 1 || report.Tools[0].Error == "" {
		t.Fatalf("malformed successful scanner output must not look clean: %#v", report.Tools)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("malformed scanner output must not produce fabricated findings: %#v", report.Findings)
	}
}

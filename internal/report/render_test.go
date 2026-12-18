package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestSARIFIsValidJSONAndRedactsMessages(t *testing.T) {
	result := scan.Result{Findings: []scan.Finding{{Path: "app.env", Line: 4, Rule: "github-token", Severity: "high", Message: "Potential secret value detected; matched content is redacted.", Fingerprint: "abc"}}}
	data, err := SARIF(result)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	if value["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %#v", value["version"])
	}
	if strings.Contains(string(data), "ghp_") {
		t.Fatal("SARIF output must not contain a matched token")
	}
}

func TestHTMLReportEscapesFileNamesAndRendersInventory(t *testing.T) {
	result := scan.Result{Root: "/tmp/project", Summary: scan.Summary{IncludedFiles: 1, IncludedBytes: 8}, Files: []scan.FileEntry{{Path: "<script>.txt", Type: "file", Included: true, Size: 8}}}
	output, err := HTML(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "<script>.txt") || !strings.Contains(output, "&lt;script&gt;.txt") {
		t.Fatal("HTML path should be escaped")
	}
}

func TestTextReportEscapesTerminalControlCharacters(t *testing.T) {
	result := scan.Result{Findings: []scan.Finding{{Path: "bad\x1b[31m.txt", Rule: "test", Severity: "high", Message: "line one\nline two"}}}
	output := Text(result, "")
	if strings.ContainsRune(output, '\x1b') || strings.Contains(output, "line one\nline two") {
		t.Fatalf("text output contains terminal control characters or forged lines: %q", output)
	}
	if !strings.Contains(output, `\u001b`) || !strings.Contains(output, `\u000a`) {
		t.Fatalf("escaped control markers were not visible in text output: %q", output)
	}
}

func TestGitHubAnnotationEscapesCommandCharacters(t *testing.T) {
	result := scan.Result{Findings: []scan.Finding{{Path: "bad:file.txt", Line: 5, Rule: "rule", Severity: "critical", Message: "bad, output\nnext"}}}
	output := GitHub(result)
	for _, token := range []string{"::error", "%3A", "%2C", "%0A"} {
		if !strings.Contains(output, token) {
			t.Fatalf("expected %q in annotation output %q", token, output)
		}
	}
}

func TestHTMLFindingCountExcludesSuppressedFindings(t *testing.T) {
	result := scan.Result{
		Findings: []scan.Finding{
			{Path: "visible.txt", Rule: "visible-rule", Severity: "high", Message: "visible"},
			{Path: "suppressed.txt", Rule: "suppressed-rule", Severity: "medium", Message: "suppressed", Suppressed: true},
		},
	}
	output, err := HTML(result)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `<div class="value">1</div>`) {
		t.Fatalf("HTML findings summary should count only visible findings: %s", output)
	}
	if strings.Contains(output, "suppressed-rule") {
		t.Fatal("suppressed finding should not appear in the HTML report")
	}
}

func TestDockerfileSourceResolutionAppearsAcrossReports(t *testing.T) {
	reason := "Source is resolved from a build stage, not the local build context."

	result := scan.Result{
		Root:       "/tmp/project",
		Dockerfile: "Dockerfile",
		CopyChecks: []scan.CopyCheck{
			{
				Line:        3,
				Instruction: "COPY",
				Source:      "/out/app",
				Status:      "UNCHECKED",
				Reason:      reason,
			},
		},
		Findings: []scan.Finding{
			{
				Path:        "Dockerfile",
				Line:        3,
				Rule:        "dockerfile-source-unchecked",
				Severity:    "medium",
				Message:     reason,
				Fingerprint: "unchecked-copy-source",
			},
		},
	}

	textOutput := Text(result, "")
	markdownOutput := Markdown(result)

	jsonOutput, err := JSON(result)
	if err != nil {
		t.Fatal(err)
	}

	sarifOutput, err := SARIF(result)
	if err != nil {
		t.Fatal(err)
	}

	githubOutput := GitHub(result)

	htmlOutput, err := HTML(result)
	if err != nil {
		t.Fatal(err)
	}

	outputs := map[string]string{
		"text":     textOutput,
		"markdown": markdownOutput,
		"json":     string(jsonOutput),
		"sarif":    string(sarifOutput),
		"github":   githubOutput,
		"html":     htmlOutput,
	}

	for name, output := range outputs {
		if !strings.Contains(output, "dockerfile-source-unchecked") &&
			name != "text" && name != "markdown" && name != "html" && name != "json" {
			t.Errorf("%s report does not expose the unresolved-source finding", name)
		}
	}

	for _, name := range []string{"text", "markdown", "json", "html"} {
		output := outputs[name]
		if !strings.Contains(output, "UNCHECKED") ||
			!strings.Contains(output, "/out/app") ||
			!strings.Contains(output, reason) {
			t.Errorf("%s report omits unresolved source details", name)
		}
	}

	if !strings.Contains(outputs["sarif"], `"level": "warning"`) ||
		!strings.Contains(outputs["sarif"], "dockerfile-source-unchecked") {
		t.Errorf("SARIF must expose the unresolved source as a warning: %s", outputs["sarif"])
	}

	if !strings.Contains(outputs["github"], "::warning") ||
		!strings.Contains(outputs["github"], "dockerfile-source-unchecked") {
		t.Errorf("GitHub output must expose the unresolved source as a warning: %s", outputs["github"])
	}
}

func TestCredentialBearingCopySourcesNeverAppearInReports(t *testing.T) {
	root := t.TempDir()
	dockerfile := "FROM scratch\n" +
		"ADD https://synthetic-user:synthetic-password@registry.example/archive?access_token=short&platform=linux /tmp/archive\n" +
		"COPY --from=registry.example/ghp_" + strings.Repeat("a", 30) + " /out /app\n"
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte(dockerfile), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := scan.Run(scan.Options{Root: root, Dockerfile: "Dockerfile", MaxFileBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]string{
		"text":     Text(result, ""),
		"markdown": Markdown(result),
		"github":   GitHub(result),
	}
	jsonOutput, err := JSON(result)
	if err != nil {
		t.Fatal(err)
	}
	outputs["json"] = string(jsonOutput)
	sarifOutput, err := SARIF(result)
	if err != nil {
		t.Fatal(err)
	}
	outputs["sarif"] = string(sarifOutput)
	htmlOutput, err := HTML(result)
	if err != nil {
		t.Fatal(err)
	}
	outputs["html"] = htmlOutput
	for name, output := range outputs {
		for _, leaked := range []string{"synthetic-user", "synthetic-password", "access_token=short", "ghp_"} {
			if strings.Contains(output, leaked) {
				t.Errorf("%s report leaked credential component %q: %s", name, leaked, output)
			}
		}
	}
}

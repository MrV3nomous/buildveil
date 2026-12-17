package report

import (
	"encoding/json"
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

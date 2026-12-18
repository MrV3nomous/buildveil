package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestIncompleteScanIsExplicitAcrossReportFormats(t *testing.T) {
	result := scan.Result{
		SchemaVersion: "1.0",
		Root:          "fixture",
		Summary: scan.Summary{
			Incomplete:     true,
			FilesSkipped:   1,
			FilesInspected: 2,
		},
		Findings: []scan.Finding{
			{
				Path:        ".",
				Rule:        "scan-incomplete",
				Severity:    "high",
				Message:     "One or more included context entries were not fully inspected.",
				Fingerprint: "incomplete-fixture",
			},
		},
	}

	t.Run("JSON exposes incomplete summary", func(t *testing.T) {
		output, err := JSON(result)
		if err != nil {
			t.Fatalf("render JSON: %v", err)
		}

		var decoded struct {
			Summary struct {
				Incomplete bool `json:"incomplete"`
			} `json:"summary"`
		}
		if err := json.Unmarshal(output, &decoded); err != nil {
			t.Fatalf("decode JSON: %v", err)
		}
		if !decoded.Summary.Incomplete {
			t.Error("JSON summary must explicitly report incomplete=true")
		}
	})

	t.Run("SARIF contains incomplete finding", func(t *testing.T) {
		output, err := SARIF(result)
		if err != nil {
			t.Fatalf("render SARIF: %v", err)
		}

		for _, expected := range []string{
			"scan-incomplete",
			"One or more included context entries were not fully inspected.",
			`"level": "error"`,
		} {
			if !strings.Contains(string(output), expected) {
				t.Errorf("SARIF output is missing %q", expected)
			}
		}
	})

	t.Run("text report warns", func(t *testing.T) {
		output := Text(result, "")
		if !strings.Contains(output, "WARNING: scan is incomplete.") {
			t.Error("text report must prominently warn that the scan is incomplete")
		}
	})

	t.Run("Markdown report warns", func(t *testing.T) {
		output := Markdown(result)
		if !strings.Contains(output, "This scan was incomplete.") {
			t.Error("Markdown report must warn that the scan is incomplete")
		}
	})

	t.Run("GitHub annotations warn", func(t *testing.T) {
		output := GitHub(result)
		if !strings.Contains(output, "Buildveil incomplete scan") {
			t.Error("GitHub output must emit an incomplete-scan warning")
		}
	})

	t.Run("HTML report warns", func(t *testing.T) {
		output, err := HTML(result)
		if err != nil {
			t.Fatalf("render HTML: %v", err)
		}
		if !strings.Contains(output, "This scan is incomplete.") {
			t.Error("HTML report must prominently warn that the scan is incomplete")
		}
	})
}

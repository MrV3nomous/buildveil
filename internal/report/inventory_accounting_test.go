package report

import (
	"strings"
	"testing"

	"github.com/MrV3nomous/buildveil/internal/scan"
)

func TestInventoryAccountingIsExplainedAcrossReports(t *testing.T) {
	result := scan.Result{
		Summary: scan.Summary{
			IncludedFiles:     2,
			ExcludedFiles:     1,
			IncludedBytes:     12,
			ExcludedBytes:     4,
			FilesInspected:    1,
			DirectoriesPruned: 3,
		},
	}

	textOutput := Text(result, "")
	for _, expected := range []string{
		"Included entries: 2",
		"Excluded observed entries: 1",
		"Pruned directories: 3",
		"observed non-directory entries only",
		"include Dockerfile/ignore metadata",
		"not estimates of bytes transferred to a builder",
	} {
		if !strings.Contains(textOutput, expected) {
			t.Errorf("text report is missing %q", expected)
		}
	}

	markdownOutput := Markdown(result)
	for _, expected := range []string{
		"Included entries",
		"Excluded observed entries",
		"Pruned directories",
		"observed non-directory entries only",
		"include Dockerfile/ignore metadata",
	} {
		if !strings.Contains(markdownOutput, expected) {
			t.Errorf("Markdown report is missing %q", expected)
		}
	}

	htmlOutput, err := HTML(result)
	if err != nil {
		t.Fatalf("render HTML report: %v", err)
	}
	for _, expected := range []string{
		"Included entries",
		"Excluded observed entries",
		"3 ignored directories were pruned",
		"observed non-directory entries only",
		"include Dockerfile/ignore metadata",
	} {
		if !strings.Contains(htmlOutput, expected) {
			t.Errorf("HTML report is missing %q", expected)
		}
	}
}

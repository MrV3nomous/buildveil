package scan

import (
	"strings"
	"testing"
)

func TestContextResourceBudgetsAllowExactBoundary(t *testing.T) {
	root := t.TempDir()
	ignoreContents := "excluded.tmp\n"
	includedContents := strings.Repeat("x", 64)

	writeFile(t, root, ".dockerignore", ignoreContents)
	writeFile(t, root, "main.txt", includedContents)
	writeFile(t, root, "excluded.tmp", "this file is ignored")

	exactBytes := int64(len(ignoreContents) + len(includedContents))

	result, err := Run(Options{
		Root:            root,
		ContextOnly:     true,
		MaxFileBytes:    4096,
		MaxContextBytes: exactBytes,
		MaxContextFiles: 2,
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	if result.Summary.ContextLimitExceeded {
		t.Error("exactly reaching both configured budgets must not exceed either limit")
	}
	if result.Summary.Incomplete {
		t.Error("a context exactly at both budgets must remain complete")
	}
	if result.Summary.IncludedFiles != 2 {
		t.Errorf("included entries = %d, want 2 (metadata and main.txt)", result.Summary.IncludedFiles)
	}
	if result.Summary.IncludedBytes != exactBytes {
		t.Errorf("included bytes = %d, want %d", result.Summary.IncludedBytes, exactBytes)
	}
	if result.Summary.ExcludedFiles != 1 {
		t.Errorf("excluded entries = %d, want 1", result.Summary.ExcludedFiles)
	}
	if result.Summary.FilesInspected != 2 {
		t.Errorf("inspected files = %d, want 2 (ignore metadata and main.txt)", result.Summary.FilesInspected)
	}
	if result.Summary.FilesSkipped != 0 {
		t.Errorf("skipped files = %d, want 0", result.Summary.FilesSkipped)
	}

	var foundIgnore, foundMain, foundExcluded bool
	for _, entry := range result.Files {
		switch entry.Path {
		case ".dockerignore":
			foundIgnore = true
			if !entry.Included || !entry.Metadata {
				t.Error(".dockerignore must be included and identified as metadata")
			}
		case "main.txt":
			foundMain = true
			if !entry.Included {
				t.Error("main.txt should be included")
			}
		case "excluded.tmp":
			foundExcluded = true
			if entry.Included {
				t.Error("excluded.tmp should be excluded")
			}
		}
	}
	if !foundIgnore || !foundMain || !foundExcluded {
		t.Errorf("inventory entries missing: ignore=%t main=%t excluded=%t", foundIgnore, foundMain, foundExcluded)
	}

	for _, finding := range result.Findings {
		if finding.Rule == "context-budget-exceeded" || finding.Rule == "scan-incomplete" {
			t.Errorf("exact-boundary scan produced unexpected finding %q", finding.Rule)
		}
	}
}

package scan

import "testing"

func TestInventoryEntryLimitBoundaryAndStop(t *testing.T) {
	root := t.TempDir()
	names := []string{"a.txt", "b.txt", "c.txt", "d.txt"}

	for _, name := range names {
		writeFile(t, root, name, "ordinary content\n")
	}

	options := Options{
		Root:         root,
		ContextOnly:  true,
		MaxFileBytes: 4096,
	}

	t.Run("exact limit remains complete", func(t *testing.T) {
		result, err := runWithInventoryLimit(options, len(names))
		if err != nil {
			t.Fatalf("scan failed: %v", err)
		}

		if result.Summary.Incomplete {
			t.Error("inventory exactly at the entry limit must remain complete")
		}
		if result.Summary.ContextLimitExceeded {
			t.Error("inventory exactly at the entry limit must not exceed the limit")
		}
		if len(result.Files) != len(names) {
			t.Errorf("inventory entries = %d, want %d", len(result.Files), len(names))
		}
		if result.Summary.IncludedFiles != len(names) {
			t.Errorf("included entries = %d, want %d", result.Summary.IncludedFiles, len(names))
		}
		if result.Summary.FilesInspected != len(names) {
			t.Errorf("inspected files = %d, want %d", result.Summary.FilesInspected, len(names))
		}
		if result.Summary.FilesSkipped != 0 {
			t.Errorf("skipped entries = %d, want 0", result.Summary.FilesSkipped)
		}
	})

	t.Run("first entry beyond limit stops inventory", func(t *testing.T) {
		limit := len(names) - 1
		result, err := runWithInventoryLimit(options, limit)
		if err != nil {
			t.Fatalf("scan failed: %v", err)
		}

		if !result.Summary.Incomplete {
			t.Error("inventory beyond the entry limit must be incomplete")
		}
		if !result.Summary.ContextLimitExceeded {
			t.Error("inventory entry limit must set ContextLimitExceeded")
		}
		if len(result.Files) != limit {
			t.Errorf("inventory entries = %d, want %d", len(result.Files), limit)
		}
		if result.Summary.IncludedFiles != limit {
			t.Errorf("included entries = %d, want %d", result.Summary.IncludedFiles, limit)
		}
		if result.Summary.FilesSkipped != 1 {
			t.Errorf("skipped entries = %d, want 1", result.Summary.FilesSkipped)
		}

		var foundLimit, foundIncomplete bool
		for _, finding := range result.Findings {
			if finding.Rule == "context-entry-limit-exceeded" && finding.Severity == "high" {
				foundLimit = true
			}
			if finding.Rule == "scan-incomplete" {
				foundIncomplete = true
			}
		}
		if !foundLimit {
			t.Error("expected high-severity context-entry-limit-exceeded finding")
		}
		if !foundIncomplete {
			t.Error("expected scan-incomplete finding")
		}
	})
}

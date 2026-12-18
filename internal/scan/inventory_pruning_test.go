package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInventoryPrunedIgnoredDirectoryDoesNotCountUnvisitedDescendants(t *testing.T) {
	root := t.TempDir()

	write := func(path, content string) {
		t.Helper()

		fullPath := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatalf("create parent for %s: %v", path, err)
		}
		if err := os.WriteFile(fullPath, []byte(content), 0600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	ignoreContents := "private\n"
	publicContents := "public application file\n"
	privateContents := "excluded nested file with content\n"

	write(".dockerignore", ignoreContents)
	write("public.txt", publicContents)
	write("private/nested/secret.txt", privateContents)

	result, err := Run(Options{
		Root:         root,
		MaxFileBytes: 4096,
		ContextOnly:  true,
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	inventory := make(map[string]FileEntry, len(result.Files))
	for _, entry := range result.Files {
		inventory[entry.Path] = entry
	}

	privateDir, exists := inventory["private/"]
	if !exists {
		t.Fatal("ignored directory should remain visible in the inventory")
	}
	if privateDir.Included {
		t.Fatal("ignored directory should be excluded")
	}

	if _, exists := inventory["private/nested/secret.txt"]; exists {
		t.Fatal("descendant of a pruned directory should not be inventoried")
	}

	if !inventory[".dockerignore"].Included || !inventory[".dockerignore"].Metadata {
		t.Fatal("effective ignore file should be included as metadata")
	}
	if !inventory["public.txt"].Included {
		t.Fatal("public file should be included")
	}

	expectedIncludedBytes := int64(len(ignoreContents) + len(publicContents))
	if result.Summary.IncludedFiles != 2 {
		t.Errorf("included files = %d, want 2", result.Summary.IncludedFiles)
	}
	if result.Summary.IncludedBytes != expectedIncludedBytes {
		t.Errorf("included bytes = %d, want %d",
			result.Summary.IncludedBytes, expectedIncludedBytes)
	}

	if result.Summary.ExcludedFiles != 0 {
		t.Errorf("excluded files = %d, want 0 observed file entries",
			result.Summary.ExcludedFiles)
	}
	if result.Summary.ExcludedBytes != 0 {
		t.Errorf("excluded bytes = %d, want 0 observed file bytes",
			result.Summary.ExcludedBytes)
	}
	if result.Summary.DirectoriesPruned != 1 {
		t.Errorf("directories pruned = %d, want 1",
			result.Summary.DirectoriesPruned)
	}
	if result.Summary.Incomplete {
		t.Error("pruning a fully ignored directory should not make the scan incomplete")
	}
}

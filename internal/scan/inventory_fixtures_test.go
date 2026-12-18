package scan

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

func TestInventoryApplicationFixtureAccountsFilesAndBytes(t *testing.T) {
	root := t.TempDir()

	fixtures := map[string]string{
		"Dockerfile":           "FROM scratch\n",
		".dockerignore":        "private.txt\n*.tmp\n",
		"app/main.go":          "package app\n",
		"config/settings.json": "{\"enabled\":true}\n",
		"private.txt":          "excluded\n",
		"cache.tmp":            "temporary\n",
	}

	expectedIncluded := map[string]string{
		"Dockerfile":           fixtures["Dockerfile"],
		".dockerignore":        fixtures[".dockerignore"],
		"app/main.go":          fixtures["app/main.go"],
		"config/settings.json": fixtures["config/settings.json"],
	}

	expectedExcluded := map[string]string{
		"private.txt": fixtures["private.txt"],
		"cache.tmp":   fixtures["cache.tmp"],
	}

	for path, content := range fixtures {
		writeFile(t, root, path, content)
	}

	result, err := Run(Options{
		Root:         root,
		Dockerfile:   "Dockerfile",
		MaxFileBytes: 4096,
		Top:          10,
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	var includedBytes int64
	for _, content := range expectedIncluded {
		includedBytes += int64(len(content))
	}

	var excludedBytes int64
	for _, content := range expectedExcluded {
		excludedBytes += int64(len(content))
	}

	if result.Summary.IncludedFiles != len(expectedIncluded) {
		t.Errorf("included files = %d, want %d",
			result.Summary.IncludedFiles, len(expectedIncluded))
	}
	if result.Summary.ExcludedFiles != len(expectedExcluded) {
		t.Errorf("excluded files = %d, want %d",
			result.Summary.ExcludedFiles, len(expectedExcluded))
	}
	if result.Summary.IncludedBytes != includedBytes {
		t.Errorf("included bytes = %d, want %d",
			result.Summary.IncludedBytes, includedBytes)
	}
	if result.Summary.ExcludedBytes != excludedBytes {
		t.Errorf("excluded bytes = %d, want %d",
			result.Summary.ExcludedBytes, excludedBytes)
	}

	if result.Summary.FilesInspected != 4 {
		t.Errorf("files inspected = %d, want 4 (including scanned ignore metadata)",
			result.Summary.FilesInspected)
	}
	if result.Summary.FilesSkipped != 0 {
		t.Errorf("files skipped = %d, want 0",
			result.Summary.FilesSkipped)
	}
	if result.Summary.Incomplete {
		t.Error("expected a complete application inventory")
	}

	inventory := make(map[string]FileEntry, len(result.Files))
	for _, entry := range result.Files {
		inventory[entry.Path] = entry
	}

	for path, content := range expectedIncluded {
		entry, exists := inventory[path]
		if !exists {
			t.Errorf("included path %q missing from inventory", path)
			continue
		}
		if !entry.Included {
			t.Errorf("path %q should be included", path)
		}
		if entry.Size != int64(len(content)) {
			t.Errorf("%s size = %d, want %d",
				path, entry.Size, len(content))
		}
	}

	for path, content := range expectedExcluded {
		entry, exists := inventory[path]
		if !exists {
			t.Errorf("excluded path %q missing from inventory", path)
			continue
		}
		if entry.Included {
			t.Errorf("path %q should be excluded", path)
		}
		if entry.Size != int64(len(content)) {
			t.Errorf("%s size = %d, want %d",
				path, entry.Size, len(content))
		}
	}

	for _, path := range []string{"Dockerfile", ".dockerignore"} {
		entry := inventory[path]
		if !entry.Metadata {
			t.Errorf("%s should be marked as metadata", path)
		}
	}

	directories := make(map[string]LargestEntry)
	for _, entry := range result.Summary.LargestDirectories {
		directories[entry.Path] = entry
	}

	expectedDirectories := map[string]string{
		"app/":    fixtures["app/main.go"],
		"config/": fixtures["config/settings.json"],
	}

	for path, content := range expectedDirectories {
		entry, exists := directories[path]
		if !exists {
			t.Errorf("largest-directory entry %q missing", path)
			continue
		}
		if entry.Files != 1 || entry.Bytes != int64(len(content)) {
			t.Errorf("%s statistics = files:%d bytes:%d, want files:1 bytes:%d",
				path, entry.Files, entry.Bytes, len(content))
		}
	}
}

func TestInventoryLargeTreeIsCompleteAndAccurate(t *testing.T) {
	root := t.TempDir()

	const (
		directoryCount = 24
		filesPerDir    = 32
		topCount       = directoryCount + 1
	)

	expectedFiles := make(map[string]int64)
	expectedDirectoryBytes := make(map[string]int64)
	expectedDirectoryFiles := make(map[string]int)
	var totalBytes int64

	for directory := 0; directory < directoryCount; directory++ {
		dir := fmt.Sprintf("packages/pkg-%02d", directory)

		for file := 0; file < filesPerDir; file++ {
			path := fmt.Sprintf("%s/file-%02d.txt", dir, file)
			content := fmt.Sprintf(
				"package=%02d file=%02d payload=%s\n",
				directory,
				file,
				strings.Repeat("x", (directory+file)%23+1),
			)

			writeFile(t, root, path, content)

			size := int64(len(content))
			expectedFiles[path] = size
			expectedDirectoryBytes[dir+"/"] += size
			expectedDirectoryFiles[dir+"/"]++
			expectedDirectoryBytes["packages/"] += size
			expectedDirectoryFiles["packages/"]++
			totalBytes += size
		}
	}

	result, err := Run(Options{
		Root:         root,
		ContextOnly:  true,
		MaxFileBytes: 4096,
		Top:          topCount,
	})
	if err != nil {
		t.Fatalf("large-tree scan failed: %v", err)
	}

	actualFiles := make(map[string]int64)
	for _, entry := range result.Files {
		if entry.Type != "file" {
			continue
		}
		if !entry.Included {
			t.Errorf("unexpected excluded file %q", entry.Path)
		}
		actualFiles[entry.Path] = entry.Size
	}

	if len(actualFiles) != len(expectedFiles) {
		t.Errorf("inventory has %d files, want %d",
			len(actualFiles), len(expectedFiles))
	}

	for path, expectedSize := range expectedFiles {
		actualSize, exists := actualFiles[path]
		if !exists {
			t.Errorf("missing file %q", path)
			continue
		}
		if actualSize != expectedSize {
			t.Errorf("%s size = %d, want %d",
				path, actualSize, expectedSize)
		}
	}

	if result.Summary.IncludedFiles != len(expectedFiles) {
		t.Errorf("included files = %d, want %d",
			result.Summary.IncludedFiles, len(expectedFiles))
	}
	if result.Summary.IncludedBytes != totalBytes {
		t.Errorf("included bytes = %d, want %d",
			result.Summary.IncludedBytes, totalBytes)
	}
	if result.Summary.FilesInspected != len(expectedFiles) {
		t.Errorf("files inspected = %d, want %d",
			result.Summary.FilesInspected, len(expectedFiles))
	}
	if result.Summary.ExcludedFiles != 0 || result.Summary.ExcludedBytes != 0 {
		t.Errorf("unexpected exclusions: files=%d bytes=%d",
			result.Summary.ExcludedFiles, result.Summary.ExcludedBytes)
	}
	if result.Summary.FilesSkipped != 0 || result.Summary.Incomplete {
		t.Errorf("large-tree scan should be complete: %#v", result.Summary)
	}
	if result.Summary.DirectoriesPruned != 0 {
		t.Errorf("unexpected pruned directories: %d",
			result.Summary.DirectoriesPruned)
	}

	expectedLargest := make([]LargestEntry, 0, len(expectedFiles))
	for path, size := range expectedFiles {
		expectedLargest = append(expectedLargest, LargestEntry{
			Path:  path,
			Bytes: size,
		})
	}

	sort.Slice(expectedLargest, func(i, j int) bool {
		if expectedLargest[i].Bytes == expectedLargest[j].Bytes {
			return expectedLargest[i].Path < expectedLargest[j].Path
		}
		return expectedLargest[i].Bytes > expectedLargest[j].Bytes
	})

	if len(result.Summary.LargestFiles) != topCount {
		t.Fatalf("largest files count = %d, want %d",
			len(result.Summary.LargestFiles), topCount)
	}

	for i := 0; i < topCount; i++ {
		actual := result.Summary.LargestFiles[i]
		expected := expectedLargest[i]
		if actual.Path != expected.Path || actual.Bytes != expected.Bytes {
			t.Errorf("largest file #%d = %#v, want %#v",
				i, actual, expected)
		}
	}

	actualDirectories := make(map[string]LargestEntry)
	for _, entry := range result.Summary.LargestDirectories {
		actualDirectories[entry.Path] = entry
	}

	if len(actualDirectories) != len(expectedDirectoryBytes) {
		t.Errorf("largest directories count = %d, want %d",
			len(actualDirectories), len(expectedDirectoryBytes))
	}

	for path, expectedBytes := range expectedDirectoryBytes {
		actual, exists := actualDirectories[path]
		if !exists {
			t.Errorf("missing directory statistics for %q", path)
			continue
		}
		if actual.Bytes != expectedBytes ||
			actual.Files != expectedDirectoryFiles[path] {
			t.Errorf("%s statistics = %#v, want files:%d bytes:%d",
				path, actual,
				expectedDirectoryFiles[path], expectedBytes)
		}
	}
}

func TestContextByteBudgetMakesInventoryIncomplete(t *testing.T) {
	root := t.TempDir()
	content := strings.Repeat("x", 64)
	writeFile(t, root, "large.bin", content)

	result, err := Run(Options{
		Root:            root,
		ContextOnly:     true,
		MaxFileBytes:    4096,
		MaxContextBytes: 32,
	})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	if !result.Summary.ContextLimitExceeded {
		t.Fatal("expected context byte limit to be exceeded")
	}
	if !result.Summary.Incomplete {
		t.Fatal("expected byte-limited scan to be incomplete")
	}
	if result.Summary.IncludedFiles != 1 {
		t.Errorf("included files = %d, want 1", result.Summary.IncludedFiles)
	}
	if result.Summary.IncludedBytes != int64(len(content)) {
		t.Errorf("included bytes = %d, want %d",
			result.Summary.IncludedBytes, len(content))
	}
	if result.Summary.FilesSkipped != 1 {
		t.Errorf("files skipped = %d, want 1", result.Summary.FilesSkipped)
	}
	if result.Summary.FilesInspected != 0 {
		t.Errorf("files inspected = %d, want 0", result.Summary.FilesInspected)
	}

	foundBudgetFinding := false
	for _, finding := range result.Findings {
		if finding.Rule == "context-budget-exceeded" {
			foundBudgetFinding = true
			break
		}
	}
	if !foundBudgetFinding {
		t.Fatal("expected context-budget-exceeded finding")
	}

	foundStoppedEntry := false
	for _, entry := range result.Files {
		if entry.Path == "large.bin" &&
			strings.Contains(entry.InspectionNote, "configured build-context budget") {
			foundStoppedEntry = true
		}
	}
	if !foundStoppedEntry {
		t.Fatalf("expected the limit-triggering file to explain why inspection stopped: %#v",
			result.Files)
	}
}

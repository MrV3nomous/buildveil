package scan

import (
	"strings"
	"testing"

	mobypatternmatcher "github.com/moby/patternmatcher"
	mobyignorefile "github.com/moby/patternmatcher/ignorefile"
)

func TestInventoryIgnoreDecisionsMatchMobyWithDirectoryPruning(t *testing.T) {
	root := t.TempDir()

	ignoreContents := strings.Join([]string{
		"private/",
		"!private/keep.txt",
		"cache/",
		"!cache/**/keep.txt",
		"unrelated/",
		"!elsewhere/keep.txt",
		"logs/",
		"!logs/important.log",
		"*.tmp",
	}, "\n") + "\n"

	writeFile(t, root, ".dockerignore", ignoreContents)
	writeFile(t, root, "Dockerfile", "FROM scratch\n")

	writeFile(t, root, "private/keep.txt", "keep\n")
	writeFile(t, root, "private/drop.txt", "drop\n")

	writeFile(t, root, "cache/nested/keep.txt", "keep\n")
	writeFile(t, root, "cache/drop.txt", "drop\n")

	writeFile(t, root, "unrelated/hidden.txt", "hidden\n")
	writeFile(t, root, "elsewhere/keep.txt", "keep\n")

	writeFile(t, root, "logs/important.log", "important\n")
	writeFile(t, root, "logs/other.log", "ordinary\n")

	writeFile(t, root, "scratch.tmp", "temporary\n")
	writeFile(t, root, "nested/cache.tmp", "nested temporary\n")

	referencePatterns, err := mobyignorefile.ReadAll(
		strings.NewReader(ignoreContents),
	)
	if err != nil {
		t.Fatalf("Moby ignorefile parsing failed: %v", err)
	}

	reference, err := mobypatternmatcher.New(referencePatterns)
	if err != nil {
		t.Fatalf("Moby matcher construction failed: %v", err)
	}

	result, err := Run(Options{
		Root:         root,
		Dockerfile:   "Dockerfile",
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("Buildveil scan failed: %v", err)
	}

	inventory := make(map[string]FileEntry, len(result.Files))

	for _, entry := range result.Files {
		inventory[entry.Path] = entry

		if entry.Type != "file" && entry.Type != "directory" {
			continue
		}

		name := strings.TrimSuffix(entry.Path, "/")

		mobyIgnored, matchErr := reference.MatchesOrParentMatches(name)
		if matchErr != nil {
			t.Fatalf("Moby matching failed for %q: %v", name, matchErr)
		}

		expectedIncluded := !mobyIgnored

		if entry.Included != expectedIncluded {
			t.Errorf(
				"path %q: Buildveil included=%t, Moby expected included=%t",
				entry.Path,
				entry.Included,
				expectedIncluded,
			)
		}
	}

	expectedIncluded := []string{
		"private/keep.txt",
		"cache/nested/keep.txt",
		"elsewhere/keep.txt",
		"logs/important.log",
		"nested/cache.tmp",
	}

	expectedExcluded := []string{
		"private/drop.txt",
		"cache/drop.txt",
		"logs/other.log",
		"scratch.tmp",
	}

	for _, name := range expectedIncluded {
		entry, exists := inventory[name]
		if !exists {
			t.Errorf("expected re-included file %q in inventory", name)
			continue
		}
		if !entry.Included {
			t.Errorf("expected %q to be included", name)
		}
	}

	for _, name := range expectedExcluded {
		entry, exists := inventory[name]
		if !exists {
			t.Errorf("expected excluded file %q in inventory", name)
			continue
		}
		if entry.Included {
			t.Errorf("expected %q to remain excluded", name)
		}
	}

	if _, exists := inventory["unrelated/"]; !exists {
		t.Fatal("expected ignored unrelated directory to be inventoried")
	}

	if _, exists := inventory["unrelated/hidden.txt"]; exists {
		t.Error("ignored unrelated directory should have been pruned")
	}

	if result.Summary.DirectoriesPruned != 1 {
		t.Errorf(
			"expected exactly one pruned directory, got %d",
			result.Summary.DirectoriesPruned,
		)
	}

	if result.Summary.Incomplete {
		t.Error("expected a complete scan")
	}
}

func TestInventoryCRLFDockerignoreMatchesMoby(t *testing.T) {
	root := t.TempDir()

	ignoreContents := strings.Join([]string{
		"private/",
		"!private/keep.txt",
		"logs/",
		"!logs/important.log",
		"*.tmp",
	}, "\r\n") + "\r\n"

	writeFile(t, root, ".dockerignore", ignoreContents)
	writeFile(t, root, "Dockerfile", "FROM scratch\n")
	writeFile(t, root, "private/keep.txt", "keep\n")
	writeFile(t, root, "private/drop.txt", "drop\n")
	writeFile(t, root, "logs/important.log", "important\n")
	writeFile(t, root, "logs/other.log", "ordinary\n")
	writeFile(t, root, "scratch.tmp", "temporary\n")

	referencePatterns, err := mobyignorefile.ReadAll(
		strings.NewReader(ignoreContents),
	)
	if err != nil {
		t.Fatalf("Moby ignorefile parsing failed: %v", err)
	}

	reference, err := mobypatternmatcher.New(referencePatterns)
	if err != nil {
		t.Fatalf("Moby matcher construction failed: %v", err)
	}

	result, err := Run(Options{
		Root:         root,
		Dockerfile:   "Dockerfile",
		MaxFileBytes: 4096,
	})
	if err != nil {
		t.Fatalf("Buildveil scan failed: %v", err)
	}

	for _, entry := range result.Files {
		if entry.Type != "file" && entry.Type != "directory" {
			continue
		}

		name := strings.TrimSuffix(entry.Path, "/")
		mobyIgnored, matchErr := reference.MatchesOrParentMatches(name)
		if matchErr != nil {
			t.Fatalf("Moby matching failed for %q: %v", name, matchErr)
		}

		expectedIncluded := !mobyIgnored
		if entry.Included != expectedIncluded {
			t.Errorf(
				"path %q: Buildveil included=%t, Moby expected included=%t",
				entry.Path,
				entry.Included,
				expectedIncluded,
			)
		}
	}

	if result.Summary.Incomplete {
		t.Error("expected a complete CRLF scan")
	}
}
